# AudrenSDK for Swift (iOS 15+, macOS 13+)

Swift bindings for [Audren](https://github.com/audren-xyz/audren) `2.0.0`, private payments on Solana: wallets, recovery from the seed, payments to people, spend proofs, Spending Cards, claim links, receipts and proofs of holdings.

The library does no network I/O. You read accounts from your RPC endpoint and pass their raw data; it checks them and does the cryptography. It does not build transactions: the instruction layouts are in the [IDL](https://github.com/audren-xyz/audren/tree/main/idl). Keys belong to one cluster and one program. `mainnet`, `mainnet-beta` and mainnet's genesis hash name the same cluster, and the same goes for devnet; always write the name of a cluster of your own the same way. Records that hold secrets print `<REDACTED>`.

```bash
cargo +1.97.1 build -p audren-ffi --release
(cd packages/swift && swift test)
```

A complete program: [`swift/quickstart`](https://github.com/audren-xyz/examples/tree/main/swift/quickstart).

## Reading the ledger

1. Read the `MaspPool` and `PoolConfig` accounts and pass them to `audrenPlanLedgerFetch`. It says how many pages of each kind to read. A ledger above `maxPages` (default `32,768`) is refused with `PageBudgetExceeded`, before you derive an address for a number the endpoint made up.
2. Read those pages and call `audrenGmaRecoverWallet` (`audrenGmaRecoverWalletForProgram` for your own deployment). It checks the notes against the roots in `MaspPool`, the spent notes against the `ImtShard` accounts, and the memos and mails against the counts and hashes in `PoolConfig`. It returns the wallet's notes, or an error; never a part of them.
3. Store the `floors` it returns for each cluster, program and epoch, and pass them in the next time. An endpoint then cannot show you an older state.

An endpoint that makes up the accounts of step 1 as well can still show a ledger that never existed. Use an endpoint you trust, or compare two.

When a read fails, the error case says why: `MalformedAccount`, `InconsistentSnapshot` or `StaleSnapshot`. A payment that lands between two reads looks like this too. Read both accounts of step 1 again, and repeat only if one of them changed:

```swift
func shouldReadAgain(_ error: Error, poolAtRead: Data, poolNow: Data, cfgAtRead: Data, cfgNow: Data, attempt: Int) -> Bool {
    guard attempt < 4, poolNow != poolAtRead || cfgNow != cfgAtRead else { return false }
    switch error {
    case AudrenFfiError.InconsistentSnapshot, AudrenFfiError.StaleSnapshot, AudrenFfiError.MalformedAccount: return true
    default: return false
    }
}
```

Anybody who knows a wallet's address can open payment channels to it, so the search for repeat payments has a budget. If `channelScanComplete` is `false`, show the balance as incomplete and call again with `maxChannelTrials` of at least `channelTrialsNeeded`. A payment made after more than `maxChannelRotations` unused rotations in a row, or after rotation 1,024, is found only with a larger `maxChannelRotations`. `channelsAtRotationLimit` counts the channels that came close to that end.

Payment references are bytes the payer chose. Show them with `audrenInvRefText`, which leaves out control and text-direction characters. Sender and recipient of a channel hold the same key, so an entry on a channel does not prove who paid.

## Paying somebody

```swift
var entry: FfiAccount? = nil
if let address = try audrenRecipientDirectoryEntry(recipient: recipient, programId: programId) {
    entry = try await readAccount(address)  // nil when there is no such account
}
let keys = try audrenRecipientKeys(recipient: recipient, programId: programId, cluster: "mainnet-beta", entry: entry)
let payment = try audrenSendFirstContact(
    masterSeed: seed, programId: programId, cluster: "mainnet-beta", epoch: 0, recipient: keys, amount: amount, assetId: assetId)
```

`recipient` is what the user typed: a Solana address, `aud1…` or `audpq1…`. For a Solana address the keys must carry the signature of that wallet, for `aud1…` they must be the ones the address names. When they are not, or there are none, you get an `AudrenFfiError.Recipient` with a `reason` you can show. Never pay to keys from another source.

Seal the change of the payment with `invRef11` set to `salt11` of the result. `audrenRecoverOutgoingPayments` then finds what you paid to a recipient with nothing but the seed and the ledger. A payment without change leaves no such note: keep its `salt11` in the wallet's backup and pass it in `backupSalts`.

To be paid under a Solana address, the wallet registers once: sign `audrenDirectoryText` with the Solana wallet, check the signature with `audrenVerifyDirectorySignature`, and send it in `0x06 RegisterStealthDir`. The keys of an address can never be changed afterwards, only switched off.

## Spending Cards

```swift
let card = try audrenCardDerive(masterSeed: seed, terms: terms)  // a new Card
let proof = try audrenCardSignTap(
    masterSeed: seed, cardNumber: card.cardNumber, terms: terms, persistedNextTap: storedNextTap,
    tap: FfiCardTap(leafIdx: storedNextTap, recipient: shop, amount: 5_000_000, expirySlot: currentSlot + 150))
```

- **Store the counter before you use a signature.** Each of the 1,024 leaves may sign one payment or swap. Two different ones with the same leaf let others empty the Card. Write `leafIdx + 1` and the signature to durable storage first, then send. To try again, send the stored bytes.
- `audrenCardTapStatus` says what became of a payment. `.notLanded`: it can still land until its `expirySlot`. `.landed`: it paid. `.unknown`: it can no longer land, and **whether it paid is not known**, because a later leaf landed or the Card was closed. Look at the Card's transaction history before you pay again.
- What the program would always refuse is refused before it uses up a leaf. With a `fee`, `relayer` is the account that gets it, and anybody may submit the payment. `flags` is a sum: `1` closes the Card when nothing is left on it, `2` lets only `relayer` submit the payment and does not go with a fee, and for a swap `4` pays the output into the pool as a private note (`audrenCardReshield`).
- SOL paid to an address that has no account yet, as `amount` or as `fee`, has to cover the rent minimum of an account, or the transaction fails.
- `audrenFindSpendingCards` finds all Cards of a wallet from the seed. The request to the RPC endpoint is the same for every wallet, so it does not learn which Cards are yours.
- The terms are part of the Card. The same number with other terms, or on another cluster, is another Card with other keys.

## Swaps

`audrenDeriveDefiEphemeral` makes the one-time keys of a swap. Bind `escrowSalt` and `cancelHash` in `0x0D OpenDefiEscrow`. `audrenMatchDefiTickets` finds the wallet's open swaps; derive the keys again with `defiNonce` of the ticket, and `cancelKey` ends the swap at once and refunds it. Keep `cancelKey` secret until then.

## Claim links

After `audrenCreateSenderBearerLink`, call `audrenSealBearerFundingMemo` and pay `ownerPk` with the `rho` it returns, with `viewTag` and `memo55` attached to that output. A link funded with the `rho` of the link record itself is never found again, and the next scan hands out the same link.

`audrenScanSenderBearerLinks` finds the links again, claimed or not. Create the next link at `nextUnusedIndex`, or above the highest index you have used if that is larger: an endpoint can hide the latest links.

## Naming a token

A token is its mint, its decimals and its `attempt`, which is `0` unless another mint with the same id came first. Notes, receipts and proofs carry only the 62-bit id, and somebody can make a worthless mint with the id of a well-known one. Call `audrenAssetOfVault` with the pool's vault account for that id, and show a token's name only when the mint is the right one. The functions that verify receipts, view keys, bundles and proofs need the same account and accept nothing without it.

## Sharing what you did

- `audrenEncodeTxViewKey` shows one payment and nothing else.
- `audrenExportFvk` gives away the whole history, past and future, and cannot be taken back. It holds a proof that its parts belong together. `audrenDecodeFvk` checks it and refuses a key made to hide spent notes.
- `audrenProveMode3Threshold` proves "at least this much" without the balance.

## Checking a proof of holdings

State your own terms. What you leave out has the strict default: mainnet-beta, the canonical program, epoch `0`, a live snapshot, single use, and proofs valid for at most one hour.

```swift
let terms = FfiGrantExpectations(
    asset: FfiAsset(mintBytes: Data(repeating: 0, count: 32), decimals: 9), minAmount: 1_000_000_000, recipient: "desk.example")
```

`audrenVerifyMode3Presentation` compares the grant with them before it reads the proof. The slot and the time come from you, never from the presenter. The call keeps no state: when `ok`, insert all `useKeys` in one transaction into a table with a unique key **before** you grant anything, and refuse when one is already there. Pass the stored keys of the grant back as `usedKeys`, so that `maxUses` counts on. A live snapshot may be at most `3,000` slots old unless you pass `maxSnapshotAgeSlots`.
