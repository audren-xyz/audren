# Audren integration guide

Audren keeps tokens private on Solana: a public pool of notes that only their owners can read and spend. This guide shows how to use it from your code. Every TypeScript example is a finished function. Copy section 1 into a file, then add the functions you need.

| You want to use | Take |
|---|---|
| TypeScript, in Node 22+ or a browser | [`@audren-xyz/sdk`](https://www.npmjs.com/package/@audren-xyz/sdk) `2.0.0`, sections 1 to 8 |
| Rust | [`audren-client`](../crates/audren-client) `2.0.0`: the same steps with the same names in snake case. You bring the RPC client. |
| iOS or Android | [`AudrenSDK`](../packages/swift) for Swift and [`xyz.audren.sdk`](../packages/kotlin) for Kotlin, `2.0.0` |
| No SDK | Section 9: Solana RPC and the published IDLs |
| Your own Solana program | Section 10: [`audren-cpi`](../crates/audren-cpi) `2.0.0` |

Programs in all of these languages are in [`audren-xyz/examples`](https://github.com/audren-xyz/examples). You never need a gateway or an indexer. A gateway only saves your users from paying network fees with their own Solana wallet (section 7).

---

## 1. Set up

```bash
npm install @audren-xyz/sdk@2.0.0
```

```ts
import { readFileSync } from "node:fs";
import {
  AudrenLedgerState,
  AudrenWallet,
  AudrenWasmProver,
  SolanaRpcClient,
  createEd25519Signer,
  ixInitCiphertextPage,
  ixInitCompactMemoPage,
  ixInitLeafPage,
  type LedgerFloors,
  type SolanaInstruction,
} from "@audren-xyz/sdk";

const cluster = "mainnet-beta";
const epoch = 0; // the pool

const rpc = new SolanaRpcClient(process.env.RPC_URL ?? "https://api.mainnet-beta.solana.com");
const payer = createEd25519Signer(new Uint8Array(JSON.parse(readFileSync(process.env.KEYPAIR!, "utf8"))));
const wallet = AudrenWallet.fromSeed(new Uint8Array(Buffer.from(process.env.AUDREN_SEED!, "hex")));
const prover = await AudrenWasmProver.fromBytes(
  readFileSync(new URL(import.meta.resolve("@audren-xyz/sdk/wasm/audren_prover.wasm"))),
);

async function send(instructions: SolanaInstruction[], computeUnitLimit = 400_000): Promise<string> {
  const { signature } = await rpc.sendAndConfirmV1({
    feePayer: payer,
    instructions,
    config: { computeUnitLimit, priorityFeeLamports: 10_000n, heapSize: 262_144 },
  });
  return signature;
}

let floors: LedgerFloors | undefined; // keep it with the wallet

/** The pool as it is now, checked against the roots the program stores. */
async function syncLedger(): Promise<AudrenLedgerState> {
  const ledger = await AudrenLedgerState.syncFromRpc(rpc, { epoch, floors });
  floors = ledger.floors();
  return ledger;
}

/** Opens the numbered pages the next transaction writes to. Costs nothing for a page that is open already. */
function openPages({ pool, config }: AudrenLedgerState): SolanaInstruction[] {
  const page = (pageId: number) => ({ payer: payer.publicKey, epoch, pageId });
  const instructions = [
    ixInitLeafPage(page(pool.nextSeq >>> 8)),
    ixInitCompactMemoPage(page(config.activeMemoPage)),
    ixInitCiphertextPage(page(config.activeCtPage)),
  ];
  if ((pool.nextSeq & 255) === 255) instructions.push(ixInitLeafPage(page((pool.nextSeq >>> 8) + 1)));
  if (config.authMemoCount % 128 === 127) instructions.push(ixInitCompactMemoPage(page(config.activeMemoPage + 1)));
  return instructions;
}
```

- **The 32-byte seed is the money.** `AudrenWallet.generate()` makes a new one. Whoever has it can spend everything, and without it nobody can. Store it encrypted, never in a log or on a server that does not need to spend.
- **Store `floors`.** An RPC can answer with an old state in which a spent note still looks unspent. With `floors` such an answer is refused (`StaleLedgerSnapshotError`).
- **`heapSize: 262_144` is required** in every transaction that checks a proof (`0x04`, `0x05`, `0x0D`, `0x13`, `0x14`). Without it the transaction fails.
- **In a browser,** serve the `.wasm` file yourself and load it with `AudrenWasmProver.fromUrl("/audren_prover.wasm")`, or keep the page responsive with `AudrenWorkerProverClient`. Both compare the file with the hash built into the SDK. A proof takes a few seconds and needs no other download.
- **Messages for people:** `describeAudrenError(error.message)` turns a program error into a sentence that says what to do.

You already use a Solana library? Every `ix…` function returns plain data (`programId`, `keys`, `data`):

```ts
import { AccountRole, address } from "@solana/kit";
import { PublicKey, TransactionInstruction } from "@solana/web3.js";

const toKit = (ix: SolanaInstruction) => ({
  programAddress: address(ix.programId),
  accounts: ix.keys.map(({ pubkey, isSigner, isWritable }) => ({
    address: address(pubkey),
    role: isSigner
      ? isWritable ? AccountRole.WRITABLE_SIGNER : AccountRole.READONLY_SIGNER
      : isWritable ? AccountRole.WRITABLE : AccountRole.READONLY,
  })),
  data: ix.data,
});

const toWeb3 = (ix: SolanaInstruction) =>
  new TransactionInstruction({
    programId: new PublicKey(ix.programId),
    keys: ix.keys.map((key) => ({ ...key, pubkey: new PublicKey(key.pubkey) })),
    data: Buffer.from(ix.data),
  });
```

---

## 2. Put tokens into a private wallet

```ts
import {
  ASSET_KIND,
  SYSTEM_PROGRAM_ID,
  associatedTokenAddress,
  computeToken2022TransferFee,
  findAsset,
  ixDepositMasp,
  ixRegisterAssetVault,
  sealSelfBackupRandom,
} from "@audren-xyz/sdk";

/** What the builders need to know about a token. SOL is `SYSTEM_PROGRAM_ID`. */
async function loadToken(mint: string) {
  if (mint === SYSTEM_PROGRAM_ID) {
    const found = await findAsset(rpc, { mint, decimals: 9, epoch });
    return { ...found, kind: ASSET_KIND.NATIVE_SOL, program: undefined, transferFee: () => 0n, accountOf: (owner: string) => owner };
  }
  const info = await rpc.getMintDescriptor(mint, cluster);
  if (info.unsupportedReason) throw new Error(info.unsupportedReason);
  return {
    ...(await findAsset(rpc, { mint, decimals: info.decimals, epoch })),
    kind: info.isToken2022 ? ASSET_KIND.TOKEN_2022 : ASSET_KIND.SPL_TOKEN,
    program: info.tokenProgram,
    transferFee: (amount: bigint) => computeToken2022TransferFee(amount, info.transferFeeBps ?? 0, info.transferFeeMax),
    accountOf: (owner: string) => associatedTokenAddress(owner, mint, info.tokenProgram).address,
  };
}

type Token = Awaited<ReturnType<typeof loadToken>>;

/** Moves `amount` from the payer's Solana wallet into `wallet`. `reference` is up to 11 bytes only you can read. */
async function deposit(mint: string, amount: bigint, reference = ""): Promise<string> {
  const token = await loadToken(mint);
  const ledger = await syncLedger();
  const credited = amount - token.transferFee(amount);
  const note = sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, credited, token.assetId, reference);
  const instructions = openPages(ledger);
  if (!token.vault) {
    instructions.push(ixRegisterAssetVault({ payerOrAuth: payer.publicKey, epoch, asset: token.asset, tokenProg: token.program }));
  }
  instructions.push(
    ixDepositMasp({
      depositor: payer.publicKey,
      epoch,
      asset: token.asset,
      tokenProg: token.program,
      userAta: token.program && token.accountOf(payer.publicKey),
      grossAmount: amount,
      ownerPk: wallet.ownerPk,
      rho: note.rho,
      leafPageId: ledger.pool.nextSeq >>> 8,
      sb55: { ...note, memoPageId: ledger.config.activeMemoPage },
    }),
  );
  return send(instructions);
}
```

- **A deposit is public:** depositor, token, amount and `ownerPk` are visible. What happens to the note afterwards is not.
- **Any SPL token works,** and Token-2022 mints whose extensions the pool can handle. The first deposit of a token also registers its vault, which anyone may do.
- **Amounts are atomic units** (`parseTokenAmount("1.5", 6)`). The commitment covers mint and decimals, so an RPC that lies about the decimals can make a deposit fail but not change what a note is worth.
- **SOL and wrapped SOL are two tokens** in the pool.
- A vault may state a `minDeposit`, and a `depositAttester` that has to sign too: pass it as `depositAttester`.

---

## 3. Pay a person privately

`recipient` is a Solana address whose owner has registered receiving keys, or an `aud1…` or `audpq1…` address (section 4).

```ts
import {
  CH_DIR_INIT_TO_RESP,
  DEFAULT_PROGRAM_ID,
  SPEND_FLAGS,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  assetVaultPda,
  buildFoldInstructions,
  computeProofUploadPlan,
  computeSpendCtx,
  ixFinishResumableSpend,
  ixSpendMasp,
  ixStartResumableSpend,
  ixWriteProofChunk,
  lookupReceivingKeys,
  proofBufPda,
  recoverOutgoingContactChannel,
  selectSpendableNotes,
  sendFirstContact,
  type AssetIdKb,
  type DigestKb,
  type RecoveredNote,
} from "@audren-xyz/sdk";

interface Sealed { amount: bigint; rho: DigestKb; cm: DigestKb }
interface Spend {
  ledger: AudrenLedgerState;
  /** One note, or two of the same token. */
  notes: readonly RecoveredNote[];
  /** What stays yours. */
  change?: Sealed & { viewTag: Uint8Array; backup55: Uint8Array };
  /** What somebody receives privately: with a first message, or with a memo on a channel you share. */
  payment?: Sealed & { ownerPk: DigestKb; mail1166?: Uint8Array; memo?: { viewTag: Uint8Array; memo55: Uint8Array } };
  /** What leaves the pool in public: `to` is a wallet for SOL, a token account otherwise. */
  withdraw?: { amount: bigint; to: string };
  /** Needed for `withdraw` and `relay`. */
  token?: Token;
  /** Whose notes these are, when they are not `wallet`'s. */
  owner?: AudrenWallet;
  /** Who sends it instead of `payer` (section 7). */
  relay?: { feePayer: string; fee: bigint; feeDest: string };
}

/** What tells later whether a payment landed (`hasLanded` in section 7b). */
interface Sent { nullifiers: Uint8Array[]; validUntilSlot: bigint; sinceNfCount: number }
/** Stores it. Called before anything is sent, so that a crash or a timeout cannot make you pay twice. */
type Remember = (sent: Sent) => void | Promise<void>;

/** Chooses one or two notes that cover `amount`, and seals what is left over for `wallet`. */
function take(ledger: AudrenLedgerState, assetId: AssetIdKb, amount: bigint, opts?: { salt?: Uint8Array; maxInputs?: 1 | 2 }) {
  const pick = selectSpendableNotes(wallet.recoverFromLedger(ledger).unspent, assetId, amount, opts);
  if (!pick.ok) throw new Error(pick.needsConsolidation ? "Combine two notes first" : "Not enough private balance");
  return { notes: pick.selected, change: pick.change > 0n ? toMyself(pick.change, assetId, opts?.salt) : undefined };
}
const toMyself = (amount: bigint, assetId: AssetIdKb, reference?: Uint8Array) => ({
  amount,
  ...sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, amount, assetId, reference),
});

/** What the prover needs about a note. The output of a swap has keys of its own. */
const witness = ({ forest }: AudrenLedgerState, n: RecoveredNote, owner: AudrenWallet) =>
  forest.witnessFor(n.ephemSpendSk ?? owner.spendSk, n.ephemNk ?? owner.nk, n.rho, n.amount, n.assetId, n.globalPos);

/** Proves a spend. Everything in it adds up: notes = change + payment + withdraw + relay fee. */
async function prepareSpend(spend: Spend) {
  const { ledger, change, payment, withdraw, token, relay, owner = wallet } = spend;
  const [n1, n2] = spend.notes;
  const suiteId = n2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;
  const sender = relay?.feePayer ?? payer.publicKey;
  const pubAmount = withdraw?.amount ?? 0n;
  const relayerFee = relay?.fee ?? 0n;
  const pubTotal = pubAmount + relayerFee;
  const validUntilSlot = BigInt(await rpc.getSlot()) + 900n;
  const terms = {
    epoch,
    suiteId,
    targetSeq: ledger.pool.nextSeq,
    pubAmount,
    relayerFee,
    recipient: withdraw?.to,
    feeDest: relayerFee > 0n ? relay?.feeDest : undefined,
    sb55: change,
    bobCh55: payment?.memo,
    bobXwing: payment?.mail1166,
    boundRelayer: relay?.feePayer,
    validUntilSlot,
  };
  const { proofBytes } = prover.proveSpend({
    suiteId,
    domainCtx: computeSpendCtx({
      ...terms,
      flags:
        (change ? SPEND_FLAGS.HAS_CHG | SPEND_FLAGS.HAS_SB55 : 0) |
        (payment ? SPEND_FLAGS.HAS_BOB : 0) |
        (payment?.memo ? SPEND_FLAGS.HAS_BOB_CH55 : 0) |
        (payment?.mail1166 ? SPEND_FLAGS.HAS_BOB_XWING : 0) |
        (relay ? SPEND_FLAGS.BOUND_RELAYER : 0),
      assetVault: pubTotal > 0n ? assetVaultPda(DEFAULT_PROGRAM_ID, epoch, n1.assetId).address : undefined,
    }),
    forestRoots: ledger.forest.forestRoots(),
    forestBasePos: ledger.forest.forestBasePos(),
    in1: witness(ledger, n1, owner),
    in2: n2 && witness(ledger, n2, owner),
    ...(change && { hasChg: true, chgOwnerPk: wallet.ownerPk, chgRho: change.rho, chgAmount: change.amount }),
    ...(payment && { hasBob: true, bobOwnerPk: payment.ownerPk, bobRho: payment.rho, bobAmount: payment.amount }),
    pubTotal,
    pubAsset: pubTotal > 0n ? n1.assetId : [0, 0],
  });

  const nullifiers = spend.notes.map((n) => n.nullifierBytes!);
  const nonce = relay ? 0n : crypto.getRandomValues(new BigUint64Array(1))[0];
  const proofBuf = proofBufPda(DEFAULT_PROGRAM_ID, sender, nonce).address;
  const common = {
    ...terms,
    payer: sender,
    nf1: nullifiers[0],
    cmChg: change?.cm,
    cmBob: payment?.cm,
    assetKind: token?.kind ?? ASSET_KIND.NATIVE_SOL,
    assetId: n1.assetId,
    mint: token?.program && token.asset.mint,
    tokenProg: token?.program,
  };
  const start = n2 && ixStartResumableSpend({ ...common, pstateNonce: nonce, nf2: nullifiers[1], proofBuf });
  /** The settling instruction for the pool as it is when you send it. */
  const settle = ({ pool, config, imt }: AudrenLedgerState): SolanaInstruction => {
    const now = {
      ...common,
      liveNextSeq: pool.nextSeq,
      liveNfCount: pool.nfCount,
      imtWit1: imt.buildWitness(nullifiers[0]),
      memoPage1: config.activeMemoPage,
      memoPage2: change && payment?.memo && config.authMemoCount % 128 === 127 ? config.activeMemoPage + 1 : undefined,
      ctPage: config.activeCtPage,
    };
    return start
      ? ixFinishResumableSpend({
          ...now,
          proofState: start.proofStateAddress,
          proofBuf,
          nf2: { nf: nullifiers[1], imtWit: imt.buildWitness(nullifiers[1]) },
          hasChg: Boolean(change),
          hasBob: Boolean(payment),
        })
      : ixSpendMasp({ ...now, proofBuf: { address: proofBuf, autoClose: true }, proofInline: new Uint8Array(0) });
  };
  const sent: Sent = { nullifiers, validUntilSlot, sinceNfCount: ledger.pool.nfCount };
  return { proofBytes, nonce, sent, start: start?.instruction, settle };
}

async function uploadProof(proofBytes: Uint8Array, nonce: bigint): Promise<void> {
  const { chunkMax } = computeProofUploadPlan({ totalBytes: proofBytes.length, kind: "spend" });
  for (let offset = 0; offset < proofBytes.length; offset += chunkMax) {
    const chunk = proofBytes.subarray(offset, offset + chunkMax);
    await send([ixWriteProofChunk({ authority: payer.publicKey, nonce, offset, totalLen: proofBytes.length, chunk })]);
  }
}

async function sendSpend(spend: Spend, remember?: Remember): Promise<string> {
  const { proofBytes, nonce, sent, start, settle } = await prepareSpend(spend);
  await remember?.(sent);
  await uploadProof(proofBytes, nonce);
  if (start) await send([start], 1_400_000);
  let ledger = await syncLedger();
  const folds = buildFoldInstructions({ epoch, imt: ledger.imt, nullifiers: sent.nullifiers });
  if (folds.length > 0) {
    await send(folds);
    ledger = await syncLedger();
  }
  return send([...openPages(ledger), settle(ledger)], 1_400_000);
}

/** The first payment to somebody opens a channel; the change note remembers how to find it again. */
async function buildPayment(recipient: string, mint: string, amount: bigint, reference = "", fee = 0n) {
  const to = await lookupReceivingKeys(recipient, rpc, { cluster });
  const token = await loadToken(mint);
  const ledger = await syncLedger();
  const known = recoverOutgoingContactChannel(wallet.masterSeed, to.ownerPk, to.xwingPk, ledger, {
    salts: wallet.recoverFromLedger(ledger).notes.map((n) => n.invRef),
    cluster,
    epoch,
    newestOnly: true,
  });
  if (known?.recipientCanFollow) {
    const { rho, cm, ...memo } = known.channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, amount, token.assetId, reference);
    return { ledger, token, ...take(ledger, token.assetId, amount + fee), payment: { ownerPk: to.ownerPk, amount, rho, cm, memo } };
  }
  const first = sendFirstContact({
    senderSeed: wallet.masterSeed, recipient: to, amount, assetId: token.assetId, cluster, epoch, invRef: reference,
  });
  const { salt, rho, cm, mail1166 } = first;
  return { ledger, token, ...take(ledger, token.assetId, amount + fee, { salt }), payment: { ownerPk: to.ownerPk, amount, rho, cm, mail1166 } };
}

async function pay(recipient: string, mint: string, amount: bigint, remember: Remember, reference?: string): Promise<string> {
  return sendSpend(await buildPayment(recipient, mint, amount, reference), remember);
}
```

- **Pay only to keys from `lookupReceivingKeys`.** It checks the wallet's signature or the key id inside the address, so neither an RPC nor a website can put its own keys there. When it throws a `ReceivingKeysError`, do not pay; show its message.
- **Use the `salt` as in the example.** The first payment to a person carries a 1,166-byte message and opens a channel; later ones need a 55-byte memo. The channel is found again from the seed only through the salt in the change note. A first payment without change leaves none, so the next one opens a new channel. That costs a little more rent and loses nothing.
- **"Did my payment land?"** An error or a timeout does not mean that it failed. Before you pay again, ask `hasLanded` (section 7b) about what `remember` stored. The proof expires at `validUntilSlot`, and after that it can never land.
- **Error `7141`** means that more than 31 other spends landed in the same shard while you were sending. Nothing was spent: sync and send `settle(ledger)` again with the same proof. **Error `7106`** means that at least 168 notes were added while you were proving: start over.
- **Two notes:** build both witnesses from the same `ledger`, as `settle` does.
- **Who can see what:** the pool shows that some note was spent. It shows neither which one, nor payer, recipient, token or amount. The Solana account that pays the network fee is public.

### Withdraw to a Solana address, or combine two notes

```ts
import { buildCreateAtaIdempotentIx } from "@audren-xyz/sdk";

async function withdraw(mint: string, amount: bigint, toWallet: string, remember?: Remember): Promise<string> {
  const token = await loadToken(mint);
  if (token.program) {
    await send([buildCreateAtaIdempotentIx({ payer: payer.publicKey, owner: toWallet, mint, tokenProgramId: token.program }).instruction]);
  }
  const ledger = await syncLedger();
  return sendSpend({ ledger, token, ...take(ledger, token.assetId, amount), withdraw: { amount, to: token.accountOf(toWallet) } }, remember);
}

/** A transaction can use two notes at most. This turns the two largest of a token into one. */
async function combine(mint: string): Promise<string> {
  const { assetId } = await loadToken(mint);
  const ledger = await syncLedger();
  const notes = wallet.recoverFromLedger(ledger).unspent
    .filter((n) => n.assetId[0] === assetId[0] && n.assetId[1] === assetId[1])
    .sort((a, b) => (a.amount < b.amount ? 1 : -1))
    .slice(0, 2);
  if (notes.length < 2) throw new Error("There is only one note of this token");
  return sendSpend({ ledger, notes, change: toMyself(notes[0].amount + notes[1].amount, assetId) });
}
```

- **Address, token and amount of a withdrawal are public.** An amount that matches a deposit links the two. So does paying the network fee from a wallet that is known to be yours.
- A vault can limit how much leaves it in one transaction and per time window (`7123`). Split a large withdrawal.

---

## 4. Get paid, read balances, recover everything

Give people an address. `wallet.fullAddress()` works at once, but it is long (`audpq1…`, about 2,000 characters). After you have registered once, people can also use your ordinary Solana address or the short `aud1…`.

```ts
import { directoryText, ixRegisterStealthDir, utf8 } from "@audren-xyz/sdk";

/** Once per Solana wallet. Afterwards people can pay the Solana address itself, privately. */
async function registerReceivingKeys(): Promise<string> {
  const keys = { cluster, owner: payer.publicKey, ownerPk: wallet.ownerPk, xwingPk: wallet.xwingPk };
  const signature = payer.sign(utf8(directoryText(keys))); // in a browser: await solanaWallet.signMessage(…)
  await send([ixRegisterStealthDir({ ...keys, signature })]);
  return wallet.compactAddress(payer.publicKey);
}
```

- **Registered keys are final.** They can be switched off (`ixRevokeStealthDir`) but never exchanged, so that nobody who takes over the Solana wallet can redirect payments. Its rent, about 0.01 SOL, does not come back.
- **Hardware wallets** that sign messages in their own envelope cannot register, and the function says so before anything is sent. Use `audpq1…`.
- Registering shows everyone that this Solana address uses Audren. It shows no payment.

**Everything a seed owns, in one call,** on a new device, from a plain RPC:

```ts
import { recoverWalletPortfolio } from "@audren-xyz/sdk";

async function showWallet(): Promise<void> {
  const all = await recoverWalletPortfolio(wallet, rpc, { cluster, epoch, floors, ownerPubkey: payer.publicKey });
  for (const b of all.vault.balancesByAsset) console.log(b.symbol ?? b.mint ?? "unknown token", b.totalAtomic);
  console.log(all.cards.active.length, "Spending Cards"); //                  section 5
  console.log(all.claimLinks.claimable.length, "claim links not used yet"); // section 5
  console.log(all.openDefiEscrows.length, "swaps to finish or cancel"); //    section 6
  console.log("receiving keys:", all.stealthDir?.status);
  for (const warning of all.warnings) console.warn(warning);
}
```

- **Show the `warnings`.** They say what could not be read or was left out. An amount without a warning is complete.
- `mint` and `symbol` are set only when the on-chain vault proves which token it is. Never name a token yourself from its asset id.
- `stealthDir.status` `"wrong_signature"` means that your keys are registered with a signature that does not verify. Registering again repairs it.
- **What the seed does not bring back:** Spending Cards that are closed (section 5), links made with `createBearerClaimLink`, and `floors`. Store them yourself; `encryptVaultBackup` puts such things into one encrypted file.

**A shop's server** needs to see payments, not to spend them. Give it the incoming viewing key (`wallet.ivkBech32()`, `audivk1…`):

```ts
import { decodeInvRefUtf8, inspectReadOnlyViewingKeyOnChain } from "@audren-xyz/sdk";

async function receivedPayments(incomingViewingKey: string) {
  const shop = await inspectReadOnlyViewingKeyOnChain(incomingViewingKey, rpc, { cluster, epoch });
  if (!shop.ok) throw new Error(shop.reason);
  return shop.balancesByAsset.flatMap(({ mint, notes }) =>
    notes.map((n) => ({ id: n.globalPos, order: decodeInvRefUtf8(n.invRef), mint, amount: n.amount })),
  );
}
```

- **The payer writes the order number.** Compare token and amount with the order too, and credit every `id` once.
- The key shows all incoming payments, past and future, and cannot be taken back.

---

## 5. Spending Cards and claim links

### A card for everyday payments

A Spending Card is a small public balance with 1,024 one-time keys. A payment needs no proof, so it takes one transaction and signs at once. Load it from the pool, and nobody sees whose card it is.

```ts
import { existsSync, writeFileSync } from "node:fs";
import {
  CARD_FLAGS,
  SLOTS_PER_DAY,
  discoverSpendingCards,
  ixCardPay,
  ixCardReclaim,
  ixInitSpendingCard,
  selectNextSafeCardTap,
  type PqSpendingCard,
} from "@audren-xyz/sdk";

const CARD_FILE = process.env.CARD_FILE ?? "card.json";
const cardTerms = {
  cluster,
  assetKind: ASSET_KIND.NATIVE_SOL,
  mintKey: SYSTEM_PROGRAM_ID,
  reclaimDest: payer.publicKey, // public, and final: where the rest goes
  inactivitySlots: 30n * SLOTS_PER_DAY, // after a month or two without a payment anyone can trigger the return
};
const saveCard = (card: PqSpendingCard, nextTap: number) =>
  writeFileSync(CARD_FILE, JSON.stringify({ cardNumber: String(card.cardNumber), nextTap }), { flush: true });

async function openCard(lamports: bigint): Promise<PqSpendingCard> {
  if (existsSync(CARD_FILE)) throw new Error(`${CARD_FILE} belongs to another card`);
  const card = wallet.deriveSpendingCard(cardTerms);
  saveCard(card, 0);
  await send([ixInitSpendingCard({ payer: payer.publicKey, card, epoch }).instruction]);
  await withdraw(SYSTEM_PROGRAM_ID, lamports, card.address);
  return card;
}

/** The card again after a restart, on the device that made it. */
async function loadCard(): Promise<PqSpendingCard> {
  const saved = JSON.parse(readFileSync(CARD_FILE, "utf8"));
  const card = wallet.deriveSpendingCard({ ...cardTerms, cardNumber: BigInt(saved.cardNumber) });
  const onChain = await rpc.getAccountInfo(card.address);
  card.advanceMinTap(selectNextSafeCardTap(onChain?.data ?? null, saved.nextTap));
  return card;
}

async function payWithCard(card: PqSpendingCard, merchant: string, amount: bigint): Promise<string> {
  const terms = {
    recipient: merchant,
    amount,
    fee: 0n,
    flags: CARD_FLAGS.BIND_PAYER,
    expirySlot: BigInt(await rpc.getSlot()) + 300n,
  };
  const { leafIdx, proof } = await card.signTapPersisted({
    ...terms,
    relayer: payer.publicKey,
    persistNextTap: (nextTap) => saveCard(card, nextTap),
  });
  return send([ixCardPay({ ...terms, payer: payer.publicKey, cardPda: card.address, assetKind: cardTerms.assetKind, leafIdx, proof })]);
}

/** Phone lost: closes every SOL card of this seed and sends the rest to its `reclaimDest`. */
async function reclaimCards(): Promise<void> {
  const { active, warnings } = await discoverSpendingCards(wallet.masterSeed, rpc, { cluster });
  for (const warning of warnings) console.warn(warning);
  for (const card of active.filter((c) => c.isNativeSol)) {
    await send([
      ixCardReclaim({
        payer: payer.publicKey,
        cardPda: card.address,
        assetKind: card.assetKind,
        reclaimDest: card.reclaimDest,
        coldSig: card.signColdReclaim(),
      }),
    ]);
  }
}
```

- **One key, one payment.** Two different payments signed with the same key let anyone forge a third. So `persistNextTap` must have stored the number for good before it returns, a card pays from **one device only**, and in a browser you hold a lock across tabs. On any other device only reclaim, then open a new card.
- **Load a card only at an address that `card.address` or `discoverSpendingCards` gives you.** Anyone can create an account that repeats everything public about your card but answers to their key. The SDK leaves such copies out.
- **A card's payments are public** and linked to each other. `reclaimDest` is public too: use an address that may be linked to the card.
- **Token cards** also need `mint`, `tokenProg` and `cardAta` in the last two builders. `ixCardSwap` (`0x12`) swaps a token card's balance through a Solana DEX; `AudrenSwapRouter.planCardSwap` plans it.
- **Did a card payment land?** Read the card's account (`parseCardState`) at a slot after the payment's `expirySlot` and compare `nextTap` with the `leafIdx` you signed. Not higher: it did not pay and never will. Exactly one higher: it paid. More than one higher: it can no longer land, but **the counter does not say whether it paid before that**. Look in the card's transaction history before you pay again.
- **When a gateway sends the payment for a fee,** sign with `relayer: feeDest` from its quote and without `BIND_PAYER`, and give `ixCardPay` the same `feeDest`. For a token card `feeDest` is a token account, not the gateway's wallet.
- **A closed card cannot be found from the seed.** A card closes when a payment or swap with `CLOSE_CARD` empties it, or when it is reclaimed. SOL that reaches its address later is not lost: `ixCardSweepClosed` sends it to `reclaimDest`, but it needs the card's number and terms. If that can happen in your app, store both for every card you open, and keep them after it is closed.

### A claim link

A link that holds money. Whoever opens it first can take it, without having an address before.

```ts
import {
  createSenderBearerClaimLink,
  inspectBearerClaimLink,
  scanSenderBearerLinks,
  sealBearerFundingMemo,
} from "@audren-xyz/sdk";

/** `usedBefore`: how many links you have made so far, from your own records. The scan goes on from there. */
async function createClaimLink(mint: string, amount: bigint, usedBefore = 0): Promise<string> {
  const token = await loadToken(mint);
  const ledger = await syncLedger();
  const { nextUnusedIndex } = scanSenderBearerLinks(wallet.masterSeed, ledger, { cluster, startIndex: usedBefore });
  const link = createSenderBearerClaimLink(wallet.masterSeed, nextUnusedIndex, token.asset, { cluster, epoch });
  const { rho, cm, viewTag, backup55 } = sealBearerFundingMemo(link.wallet, amount, token.assetId);
  const payment = { ownerPk: link.wallet.ownerPk, amount, rho, cm, memo: { viewTag, memo55: backup55 } };
  await sendSpend({ ledger, ...take(ledger, token.assetId, amount), payment });
  return `https://example.com/${link.urlFragment}`;
}

/** Moves what a link holds into `wallet`. */
async function claim(link: string): Promise<string> {
  const ledger = await syncLedger();
  const { wallet: owner, unspentNotes: [note] } = inspectBearerClaimLink(link, ledger);
  if (!note) throw new Error("This link is empty or was already claimed");
  return sendSpend({ ledger, owner, notes: [note], change: toMyself(note.amount, note.assetId) });
}
```

- **The link is the money,** for the sender as well, until somebody claims it. Do not treat a link as payment until `claim` is confirmed.
- **Keep it in the URL fragment** (`#claim=…`), which browsers do not send to the server, and out of analytics and logs.
- `recoverWalletPortfolio` lists links that were not claimed, and you can claim them back yourself.

---

## 6. Swap or use another Solana program privately

The swap itself is public; whose it is stays private. It takes two transactions: the first proves and locks the input in a one-time escrow for exactly one route, the second runs the route and puts the output back into the pool as a private note.

```ts
import {
  AudrenSwapRouter,
  TKT_FLAGS,
  computeTicketOpenCtx,
  deriveAssetId,
  deriveDefiEphemeralRandom,
  encodeDefiRecBundle,
  ixOpenDefiEscrow,
  ixSettleDefiEscrow,
} from "@audren-xyz/sdk";

const router = new AudrenSwapRouter(DEFAULT_PROGRAM_ID, { jupiter: { apiKey: process.env.JUPITER_API_KEY } });

async function swap(fromMint: string, toMint: string, amount: bigint, slippageBps = 50): Promise<string> {
  const ledger = await syncLedger();
  const { assetId: srcAssetId } = await loadToken(fromMint);
  const { notes: [note], change } = take(ledger, srcAssetId, amount, { maxInputs: 1 });
  const nf1 = note.nullifierBytes!;

  // 1. Find a route and test it against the chain. Nothing is locked yet.
  const keys = deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey);
  const { plan, escrowAuthority: { address: owner }, dstAsset, srcTokProg, dstTokProg, dstDepositAttester } =
    await router.planPrivateSwap({
      provider: "auto", rpc, epoch, nf1, escrowSalt: keys.escrowSalt,
      inputMint: fromMint, outputMint: toMint, amount, slippageBps,
      verifySettlementTxFit: true, settlementPayer: payer.publicKey,
    });

  // 2. Lock the input for this route.
  const account = (mint: string, tokenProgramId: string) => buildCreateAtaIdempotentIx({ payer: payer.publicKey, owner, mint, tokenProgramId });
  const src = account(fromMint, srcTokProg);
  const dst = account(toMint, dstTokProg);
  const between = plan.intermediateEscrowAtas.map((a) => account(a.mint, a.tokenProgram).instruction);
  await send([src.instruction, dst.instruction, ...between]);
  const dstAssetId = deriveAssetId(dstAsset.mint, dstAsset.decimals, dstAsset.attempt);
  const lock = {
    epoch,
    suiteId: SUITE_1IN_UNION,
    nRouter: plan.remainingAccounts.length,
    targetSeq: ledger.pool.nextSeq,
    swapInAmount: amount,
    relayerFee: 0n,
    minOut: plan.effectiveMinOut,
    expirySlot: BigInt(await rpc.getSlot()) + 600n,
    escrowSrcAta: src.ata,
    escrowDstAta: dst.ata,
    recBundle: encodeDefiRecBundle(keys),
    routerProg: plan.routerProgramId,
    routerIxHash: plan.routerIxHash,
    routerAccsHash: plan.routerAccsHash,
    escrowSalt: keys.escrowSalt,
    cancelHash: keys.cancelHash,
    sb55: change,
  };
  const { proofBytes } = prover.proveSpend({
    suiteId: SUITE_1IN_UNION,
    domainCtx: computeTicketOpenCtx({
      ...lock,
      flags: TKT_FLAGS.REFUND_LEFTOVER | (change ? TKT_FLAGS.HAS_CHG | TKT_FLAGS.HAS_SB55 : 0),
      srcVault: assetVaultPda(DEFAULT_PROGRAM_ID, epoch, srcAssetId).address,
      dstVault: assetVaultPda(DEFAULT_PROGRAM_ID, epoch, dstAssetId).address,
    }),
    forestRoots: ledger.forest.forestRoots(),
    forestBasePos: ledger.forest.forestBasePos(),
    in1: witness(ledger, note, wallet),
    ...(change && { hasChg: true, chgOwnerPk: wallet.ownerPk, chgRho: change.rho, chgAmount: change.amount }),
    pubTotal: amount,
    pubAsset: srcAssetId,
  });
  const nonce = crypto.getRandomValues(new BigUint64Array(1))[0];
  await uploadProof(proofBytes, nonce);
  const now = await syncLedger();
  const open = ixOpenDefiEscrow({
    ...lock, nf1, srcAssetId, srcMint: fromMint, srcTokProg, dstAssetId, dstDepositAttester,
    payer: payer.publicKey,
    liveNextSeq: now.pool.nextSeq,
    liveNfCount: now.pool.nfCount,
    imtWit1: now.imt.buildWitness(nf1),
    refundLeftover: true,
    cmChg: change?.cm,
    memoPage: change && now.config.activeMemoPage,
    proofBuf: { address: proofBufPda(DEFAULT_PROGRAM_ID, payer.publicKey, nonce).address, autoClose: true },
    proofInline: new Uint8Array(0),
  });
  await send([...openPages(now), open], 1_400_000);

  // 3. Run the route. If that fails, take the input back at once.
  const finish = async (how: Pick<Parameters<typeof ixSettleDefiEscrow>[0], "executeRouter" | "cancelKey">) => {
    const live = await syncLedger();
    const settle = ixSettleDefiEscrow({
      ...how, epoch, nf1, srcAssetId, srcMint: fromMint, srcTokProg, dstAssetId, dstMint: toMint, dstTokProg, dstDepositAttester,
      payer: payer.publicKey,
      escrowSalt: keys.escrowSalt,
      escrowSrcAta: src.ata,
      escrowDstAta: dst.ata,
      liveNextSeq: live.pool.nextSeq,
      refundLeftover: true,
      memoPage1: live.config.activeMemoPage,
      memoPage2: how.executeRouter && live.config.authMemoCount % 128 === 127 ? live.config.activeMemoPage + 1 : undefined,
    });
    return send([...openPages(live), settle], 1_400_000);
  };
  try {
    return await finish({ executeRouter: { routerProg: plan.routerProgramId, routerAccs: plan.remainingAccounts, routerIxData: plan.routerIxData } });
  } catch (cause) {
    await finish({ cancelKey: keys.cancelKey });
    throw new Error("The swap did not go through. Your tokens are back in your private wallet.", { cause });
  }
}
```

- **After a crash** `recoverWalletPortfolio(…).openDefiEscrows` lists open swaps. `wallet.ticketCancelKey(swap.ticket)` gives the `cancelKey` again from the seed. After `expirySlot`, at most one day, anyone can trigger the refund, and only you receive it.
- **No test, no plan.** `planPrivateSwap` runs every route in a simulation and throws when it cannot. The program enforces `minOut`, so a route can fail but not pay less.
- **The route is public,** with amounts and time. An aggregator can recognise its own quote by them. The built-in adapters never tell it the escrow address; see `escrowAddressSharedWith` for your own adapters.
- **Whoever sends the second transaction receives the rent** of the ticket and the escrow accounts. If somebody else sends it for you, that is part of their pay.
- **Your own aggregator or protocol:** pass an adapter in `customAdapters`, or build the escrow call with `planArbitraryEscrowCpi`. The escrow address signs, read-only, for one instruction. A protocol that needs a writable signer works with a throwaway account instead (`planEphemeralSignerDefi`), whose address is public. `KaminoPrivateClient` and `JupiterLendPrivateClient` show both.

---

## 7. Let a gateway send for you

Whoever sends a transaction pays its fee from a public account. A gateway sends for you and takes its fee from the private amount, so your user needs no SOL and leaves no trace of a wallet. The proof is still made on your side: a gateway never sees a key and cannot change recipient or amount.

```ts
import { AudrenGatewayClient, bytesToBase64 } from "@audren-xyz/sdk";

const gateway = new AudrenGatewayClient(process.env.GATEWAY_URL ?? "https://gateway.audren.xyz");

async function payThroughGateway(recipient: string, mint: string, amount: bigint, remember: Remember, reference?: string): Promise<Sent> {
  const { feePayer } = await gateway.info();
  let spend: Spend = await buildPayment(recipient, mint, amount, reference);
  let quoteId: string;
  let quotedNotes: number;
  do {
    quotedNotes = spend.notes.length;
    const quote = await gateway.quote(
      {
        operation: "spend",
        mint,
        suiteId: quotedNotes === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION,
        hasXwing: Boolean(spend.payment?.mail1166),
        newImtShards: spend.ledger.imt.countNewShards(spend.notes.map((n) => n.nullifierBytes!)),
      },
      { amountAtomic: amount },
    );
    quoteId = quote.quoteId;
    const fee = BigInt(quote.totalFeeAtomic);
    spend = { ...(await buildPayment(recipient, mint, amount, reference, fee)), relay: { feePayer, fee, feeDest: quote.feeDest } };
  } while (spend.notes.length > quotedNotes); // the fee made a second note necessary, which costs more to send

  const { proofBytes, sent, start, settle } = await prepareSpend(spend);
  const settlement = settle(spend.ledger);
  const request = {
    quoteId,
    proofBase64: bytesToBase64(proofBytes),
    settlementIxBase64: bytesToBase64(settlement.data),
    settlementAccounts: settlement.keys,
  };
  await remember(sent);
  await gateway.relayVault(
    start
      ? { ...request, kind: "resumable_spend", suiteId: SUITE_2IN_UNION, startIxBase64: bytesToBase64(start.data), startAccounts: start.keys }
      : { ...request, kind: "spend", suiteId: SUITE_1IN_UNION },
  );
  return sent;
}
```

- **What it learns:** your IP address, the time, the token, and whether this is your first payment to that person. Not the person, the amount or your other notes.
- **It can refuse or be slow.** Then use another gateway, or send the payment yourself as in section 3. First wait until `hasLanded` no longer says `"open"`.
- `gateway.relayCard` sends Spending Card payments. Anyone can run a gateway: [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway).

## 7b. Using a gateway without trusting it

What a gateway says is a claim. Ask Solana what happened, and check what you load from it:

```ts
import { findNullifiersOnChain, syncLedgerFromGateway } from "@audren-xyz/sdk";

/** `"landed"` and `"expired"` are final. While it is `"open"`, do not pay again. */
async function hasLanded({ nullifiers, validUntilSlot, sinceNfCount }: Sent) {
  const { spent, asOfSlot } = await findNullifiersOnChain(rpc, nullifiers, { sinceNfCount, epoch });
  if (spent[0]) return "landed";
  return asOfSlot !== undefined && BigInt(asOfSlot) > validUntilSlot ? "expired" : "open";
}

/** Faster than reading the pool page by page, and checked against your own RPC. */
async function syncThroughGateway(): Promise<AudrenLedgerState> {
  const ledger = await syncLedgerFromGateway(gateway, { rpc, epoch, floors });
  floors = ledger.floors();
  return ledger;
}
```

- **Settlement.** A gateway's `"confirmed"` or `"failed"` proves nothing: it can say `"failed"` and send the proof later. Only the nullifier on chain, or its absence after `validUntilSlot`, decides. Compare with `asOfSlot`, not with a slot you asked for separately. An app with many operations keeps them in a journal and calls `reconcilePendingOperations`, which applies the same rules.
- **Fees.** `gateway.quote` throws a `GatewayFeeError` for a fee in another token than the one you move, above 0.05 SOL or 10 units of a USD stablecoin, or above 10% of `amountAtomic` for other tokens. `amountAtomic` stays on your side. Change the limits with `feePolicy`.
- **Ledger pages.** Always pass `rpc`. Then your own RPC supplies the pool's roots and history, and a gateway cannot leave out, change or add a note or memo. Without `rpc` you only know that the gateway agrees with itself.
- **What stays trusted is your RPC.** One that lies about roots and pages at once can show an old or invented pool. `floors` catches the old one. For large amounts use an RPC you run, or compare two.
- **An RPC sees a spend's `targetSeq`** in public data. One that showed you alone an older state could recognise your spend by it. `floors` limits that; your own RPC ends it.
- **Keep witnesses local.** `gateway.witness` tells the gateway which notes you are about to spend. `ledger.imt.buildWitness` tells nobody.
- Every answer of a gateway, RPC or aggregator is read with a deadline and a size limit, and foreign error text is cleaned before it reaches a message.

---

## 8. Show somebody a payment, an account or a balance

Show the least that answers the question:

| Question | Give | What the reader learns |
|---|---|---|
| Did you pay this? | `audtx1…` for one payment, or a bundle of several | These payments, and the receiver's `ownerPk` |
| Do you hold at least X? | A holdings proof | Yes or no |
| What did you receive? | `audivk1…` | All incoming payments, for good |
| What do you have? | `audfvk1…` | Everything, for good |

### Prove payments

```ts
import { createPaymentReceipt, encodeTxViewKey, verifyAudrenDisclosure } from "@audren-xyz/sdk";

/** For a payment you received, or one you made (`sendFirstContact` and the channel give you its `rho`). */
async function receipt(mint: string, note: { globalPos: number; amount: bigint; rho: DigestKb }, ownerPk = wallet.ownerPk) {
  const { asset } = await loadToken(mint);
  return encodeTxViewKey(createPaymentReceipt({ cluster, epoch, asset, ownerPk, ...note }));
}

/** Takes anything somebody shows you: a key, a link or the JSON of a receipt or bundle. */
async function check(shown: string, recipient: string, mint: string, minAmount: bigint) {
  const result = await verifyAudrenDisclosure(shown, rpc, {
    cluster,
    expectedRecipientAddress: recipient,
    expectedMint: mint,
    expectedMinAmount: minAmount,
  });
  if (!result.ok) throw new Error(result.reason);
  return result;
}
```

- **State what you expect.** Without the three `expected…` options `ok` means only that some payment exists.
- **A receipt proves that the note was paid,** not who paid it, and not that it is still unspent. Its reference and transaction signature are the holder's text.
- `createSelectiveDisclosureBundle` puts up to 256 receipts into one file; `check` accepts its JSON and adds up the totals.
- Check on your own side. Sending a receipt to a server shows that server the payment.

### Prove a balance without showing it

The verifier states its terms and asks; the wallet answers with a proof made for this question only. No transaction is sent.

```ts
import {
  PERMISSION_MAX_SLOTS_PER_SEC,
  PermissionProofVerifier,
  WalletPermissionController,
  fetchFinalizedPoolSnapshot,
  imtShardOf,
  type PermissionedHoldingsProof,
  type ProofPermissionGrant,
  type ProofPermissionRequest,
} from "@audren-xyz/sdk";

const now = () => Math.floor(Date.now() / 1000);
const permissions = new WalletPermissionController(); // in the wallet
const verifier = new PermissionProofVerifier(); //       on the verifier's side

/** Wallet: allow one proof that `recipient` may ask for. Send it with the shard numbers of the notes. */
async function allow(mint: string, minAmount: bigint, recipient: string, purpose: string) {
  const { asset, assetId } = await loadToken(mint);
  const { notes } = take(await syncLedger(), assetId, minAmount); // a proof covers two notes at most
  const grant = permissions.approveGrant({
    ...asset, cluster, epoch, recipient, purpose, minAmount,
    validFromSec: now(), validUntilSec: now() + 3_600, proofTtlSec: 300, maxUses: 1, singleUse: true,
  });
  return { grant, notes, shardIds: notes.map((n) => imtShardOf(n.nullifierBytes!)) };
}

/** Verifier: accept the grant only on your own terms, then ask about the pool as it is now. */
async function ask(grant: ProofPermissionGrant, shardIds: number[], mint: string, minAmount: bigint, me: string) {
  const { asset } = await loadToken(mint);
  verifier.registerGrant(grant, { ...asset, minAmount, recipient: me, cluster, epoch });
  const snapshot = await fetchFinalizedPoolSnapshot(rpc, { cluster, epoch, shardIds, assets: [asset], requireOnChainClock: true });
  const request = verifier.issueRequest({ grantId: grant.grantId, nowSec: now(), snapshot: { ...snapshot, slot: snapshot.slot! } });
  return { request, snapshot };
}

/** Wallet: answer with the pool of the same moment. */
async function answer(request: ProofPermissionRequest, notes: readonly RecoveredNote[]): Promise<PermissionedHoldingsProof> {
  const ledger = await AudrenLedgerState.syncFromRpc(rpc, { epoch, commitment: "finalized" });
  const [in1, in2] = notes.map((n) => witness(ledger, n, wallet));
  const answered = permissions.answerRequest({
    grantId: request.grantId, request, nowSec: now(), prover, in1, in2,
    imt: ledger.imt,
    forestRoots: ledger.forest.forestRoots(),
    forestBasePos: ledger.forest.forestBasePos(),
    expiresAtSlot: request.snapshot.slot + 300n * PERMISSION_MAX_SLOTS_PER_SEC,
  });
  if (!answered.ok) throw new Error(answered.reason); // the pool has moved on: ask for a new request
  return answered.presentation;
}

/** Verifier: `verified` says exactly what was proven, and as of which slot. */
async function accept(presentation: PermissionedHoldingsProof, { request, snapshot }: Awaited<ReturnType<typeof ask>>, me: string) {
  const verdict = verifier.verifyPresentation({
    presentation, prover, nowSec: now(),
    expectedRecipient: me,
    forestRoots: snapshot.forestRoots,
    forestBasePos: snapshot.forestBasePos,
    trustedSnapshot: request.snapshot,
    latestSlot: BigInt(await rpc.getSlot()),
    assetVaults: snapshot.assetVaults,
  });
  if (!verdict.ok) throw new Error(verdict.reason);
  return verdict;
}
```

- **The proof holds at `verified.snapshotSlot`.** The notes can be spent a moment later. A snapshot older than 3,000 slots is refused unless you allow it.
- **The verifier reads the snapshot itself** and keeps it until the answer comes. Never take it from the wallet.
- **Several servers or a restart:** insert `verdict.useKeys` into a table with a unique key before you grant anything, and load them with `registerUsed` on start. Otherwise one proof can be used once per server.
- **The shard numbers** (0 to 63) tell the verifier a little about which notes are meant. The proof also contains their nullifiers, so the verifier can see later when they are spent.

### Give read access to a wallet

```ts
import { proveFvk } from "@audren-xyz/sdk";

const viewingKey = (): Promise<string> => proveFvk(prover, wallet.identity); // audfvk1…

async function inspect(shown: string, owner: string) {
  const seen = await verifyAudrenDisclosure(shown, rpc, { cluster, prover, expectedRecipientAddress: owner });
  if (!seen.ok) throw new Error(seen.reason);
  if (seen.kind !== "viewing_key") throw new Error("This is not a viewing key");
  return seen.balancesByAsset;
}
```

- **Read the balance as "at least".** The key proves only that its parts belong together: the notes it shows are real, and spent ones cannot be passed off as unspent. It does not prove that it opens every note of the wallet, so there can be more.
- Outputs and refunds of swaps are listed with `commitmentAuthenticated: false` and not counted.
- It can never spend, and it cannot be taken back.

---

## 9. Zero-SDK raw Solana integration (direct RPC + published IDLs)

Read and check the pool with any Solana library. This looks up the commitment at a position, which is all a payment receipt claims:

```ts
import { address, createSolanaRpc, getProgramDerivedAddress } from "@solana/kit";

const AUDREN = address("AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt");
const solana = createSolanaRpc(process.env.RPC_URL ?? "https://api.mainnet-beta.solana.com");
const u32 = (n: number) => new Uint8Array(new Uint32Array([n]).buffer);

async function commitmentAt(poolEpoch: number, position: number): Promise<string | null> {
  const page = Math.floor(position / 256);
  const [leafPage] = await getProgramDerivedAddress({ programAddress: AUDREN, seeds: ["audren2_leaf", u32(poolEpoch), u32(page)] });
  const { value } = await solana.getAccountInfo(leafPage, { encoding: "base64" }).send();
  if (!value) return null;
  const data = Buffer.from(value.data[0], "base64");
  const genuine =
    value.owner === AUDREN && data.length === 8_256 && data.toString("latin1", 0, 8) === "AUDRLFP2" &&
    data.readUInt32LE(8) === poolEpoch && data.readUInt32LE(12) === page;
  if (!genuine) throw new Error("This is not the pool's leaf page");
  const slot = position % 256;
  return slot < data.readUInt16LE(16) ? data.toString("hex", 64 + slot * 32, 96 + slot * 32) : null;
}
```

Where everything is written down:

- **Instructions and their accounts:** [`idl/audren.codama.json`](../idl/audren.codama.json) and [`idl/audren.anchor.json`](../idl/audren.anchor.json). Data starts with a one-byte tag, integers are little-endian. For a token deposit, insert `[user token account (w), vault token account (w), mint, token program]` after the system program.
- **Account layouts, seeds and the rules that are easy to miss:** [WIRE_STABILITY.md](WIRE_STABILITY.md).
- **Known answers for every derivation:** [`spec/test-vectors.json`](../spec/test-vectors.json). Compare your code with them first.
- **Proofs** (`0x04`, `0x05`, `0x0D`, `0x13`) need the prover: `audren_prover.wasm`, or the crate [`audren-prover`](../crates/audren-prover).

What a wallet must derive exactly as below to find everything again (`H` is SHA-256, `LE2`, `LE4` and `LE8` are little-endian integers, `digest_from_seed` is in the test vectors):

| What | How |
|---|---|
| Asset id | first two limbs of `digest_from_seed("AUDR-ASSET-ID2\|", mint ‖ decimals ‖ attempt)`; the mint of SOL is 32 zero bytes, `attempt` is 0 unless that id was taken |
| Unspent | the nullifier is neither in its shard's tree nor in the shard's list of waiting claims; the shard is its first byte `& 63` |
| Receiving keys | read the `StealthDir` of the Solana address, then check its signature over the directory text before you pay |
| Claim links | `bearerSeed = H("AUDR-BEARER-SENDER-V3\|" ‖ program ‖ LE2(length of cluster name) ‖ cluster name ‖ LE4(epoch) ‖ seed ‖ LE8(index))`. The cluster name is `mainnet-beta` or `devnet`, in lower case and never an alias (`canonicalClusterName`) |
| Open swaps | read **all** `DefiTicket` accounts and compare `nf1` with your nullifiers on your side. Asking for your own tickets tells the RPC which notes are yours |
| Spending Cards | read all `CardAccount`s, open each `hint` with the seed, derive the card again, and compare **every** field, `wots_root` included |

---

## 10. Deposit from your own Solana program

Your program swaps, pays out or lends, and the result goes straight into a private wallet in the same transaction, whatever the amount turns out to be.

```toml
[dependencies]
audren-cpi = "2.0.0"
pinocchio = { version = "=0.12.0", features = ["cpi"] }
```

```rust
use audren_cpi::cpi::cpi_deposit_sol_defi_dst;
use pinocchio::{cpi::Signer, error::ProgramError, AccountView, ProgramResult};

/// Pays `amount` lamports from `accounts[1]` into a private wallet. `private_to` comes from the user's app:
/// `owner_pk (32) | rho (32) | defi_nonce (12) | view_tag (3) | mask (16)`.
pub fn pay_out_privately(accounts: &[AccountView], amount: u64, private_to: &[u8; 95], signer: &[Signer]) -> ProgramResult {
    let [audren, depositor, pool, root_history, pool_config, vault, vault_authority, system_program, leaf_page, memo_page, ..] = accounts
    else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    cpi_deposit_sol_defi_dst(
        audren.address(),
        depositor,
        pool,
        root_history,
        pool_config,
        vault,
        vault_authority,
        system_program,
        leaf_page,
        memo_page,
        None, // the vault's deposit attester, when it has one
        amount,
        private_to[0..32].try_into().unwrap(),
        private_to[32..64].try_into().unwrap(),
        private_to[64..76].try_into().unwrap(),
        private_to[76..79].try_into().unwrap(),
        private_to[79..95].try_into().unwrap(),
        signer,
    )
}
```

The user's app makes `private_to`, and finds the deposit again from the seed:

```ts
import { concatBytes, digestToBytes } from "@audren-xyz/sdk";

function privateDestination(): Uint8Array {
  const d = deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey);
  return concatBytes(digestToBytes(d.ephemPk), digestToBytes(d.dstRho), d.defiNonce, d.viewTagDst, d.maskDst);
}
```

- **Use a destination once.** Make a new one for every payout.
- **The depositor signs a call to Audren.** The helpers therefore refuse any program address other than the official one. If you build the call yourself, make that check too.
- `cpi_deposit_token_defi_dst` does the same for tokens and credits what arrives after a transfer fee. `cpi_deposit_sol` and `cpi_deposit_token` are for amounts the user knows in advance.
- Without `pinocchio`, use the encoders alone: `default-features = false`.
