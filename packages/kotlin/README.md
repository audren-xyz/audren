# AudrenSDK for Kotlin (`xyz.audren.sdk`, Android / JVM 21)

Optional native Kotlin SDK for **Audren** (`v1.3.0`, `PROTOCOL_VERSION = 1`), generated via UniFFI `0.32.2` over `audren-ffi`: `77` functions, `40` records (the `12` that carry secrets print `<REDACTED>`), and one exception type with `7` subclasses. Provides private Vault wallets, authenticated ledger recovery from caller-supplied Solana account data (note commitments checked against the `MaspPool` roots, spent nullifiers against the `ImtShard` roots, and authenticated memo/mail history prefixes against the `PoolConfig` rolling SHA-256 chain heads), encrypted Contact Channels, Everyday Spending Cards, Mode 1 receipt and Mode 3 Proof Permission verification, and native local spend proofs. The SDK performs no network I/O: the host fetches accounts and passes their raw data.

```bash
cargo +1.97.1 build -p audren-ffi --release
(cd packages/kotlin && gradle test)
```

## Reading the ledger

`audrenPlanLedgerFetch(poolData, cfgData)` returns how many pages of each kind to fetch (it throws `PageBudgetExceeded` for a ledger above `maxPages`, by default `32,768` pages, before the host derives a single address); `audrenGmaRecoverWallet(masterSeed, ledger, maxChannelRotations)` (and `audrenGmaRecoverWalletForProgram(...)` for custom deployments) checks the leaf pages against the `MaspPool` roots, nullifier pages against the `ImtShard` roots, and the authenticated `CompactMemoPage` / `CiphertextPage` prefixes (`auth_memo_count` / `auth_ct_count`) against the `PoolConfig` rolling SHA-256 chain heads, returning the wallet's notes plus `floors`. Mutable active pages and any uncovered records beyond the authenticated prefix are checked for structure and completeness only (and Gateway-only reads without independent RPC anchors are self-consistency checks only — a dishonest RPC supplying both anchors and pages can still present a stale or forked view). Every read names its `epoch` (default `0`): accounts that report another epoch are refused, so an endpoint cannot answer with a different epoch's ledger. Store `floors` per `(cluster, program, epoch)` and pass it back as `FfiLedgerAccounts.floors` on the next read of that epoch: an endpoint then cannot serve an older snapshot. `audrenVerifySelectiveDisclosureBundle` takes and returns the same `floors` record.

Anyone who knows a wallet's address can open Contact Channels to it, so the search for repeat payments has a budget (`maxChannelTrials`). Channels in use are searched first. If the budget runs out, `channelScanComplete` is `false`: show the balance as incomplete, and call again with `maxChannelTrials` of at least `channelTrialsNeeded`. `channelScanComplete` covers the search as asked for: a payment made after more than `maxChannelRotations` unused rotations in a row is found only with a larger `maxChannelRotations`. Rotations above `1,024` are searched only when `maxChannelRotations` is larger; `channelsAtRotationLimit` counts the channels that got that far, whose senders should make a new first contact. Sender and recipient hold the same channel key, so an entry on a channel does not prove who paid.

Payment references (`invRef`) are bytes the payer chose. Show them with `audrenInvRefText(invRef)`, which leaves out control and text-direction characters.

A failed read throws an exception whose type names the cause: `MalformedAccount` (an account is not what its address must hold), `InconsistentSnapshot` (the accounts do not describe one chain state, e.g. a deposit or history catch-up landed between two reads) or `StaleSnapshot` (older than `floors`). Read again only when either the `MaspPool` **or** `PoolConfig` bytes changed since they were read, at most `4` attempts in total; when neither changed, the same read cannot succeed:

```kotlin
fun shouldReadAgain(
    error: AudrenFfiException,
    poolAtRead: ByteArray,
    poolNow: ByteArray,
    cfgAtRead: ByteArray,
    cfgNow: ByteArray,
    attempt: Int,
): Boolean {
    if (attempt >= 4 || (poolNow.contentEquals(poolAtRead) && cfgNow.contentEquals(cfgAtRead))) return false
    return error is AudrenFfiException.InconsistentSnapshot ||
        error is AudrenFfiException.StaleSnapshot ||
        error is AudrenFfiException.MalformedAccount
}
```

## Reclaiming a Spending Card from the seed

`audrenCardSignColdReclaim(masterSeed, cardAccountData, cardAddress, cluster)` signs only for the wallet's own card: it matches the account to the seed, derives the address itself and refuses any other. The signature names no cluster, so each cluster has its own card numbers and no others are accepted: mainnet below `1,000,000`, devnet `1,000,000` to `1,999,999`, localnet `2,000,000` and up. Pass a `cardNonce` from that range when creating a card. `audrenCardSignColdReclaimFast` signed for any address and now refuses every call.

Keep one tap counter per `cardNonce`, not one per cluster: the same number has the same one-time keys on every cluster, and a key that signs two payments lets others spend from the card.

## Funding a claim link

After `audrenCreateSenderBearerLink`, call `audrenSealBearerFundingMemo(bearerSeed, amount, assetId)` and pay `ownerPk` with the `rho` it returns, with `viewTag` and `memo55` attached to that output. The `rho` in the link record itself comes without a memo: nobody finds a note funded with it, and the next scan hands out the same link again.

## Naming a token

Notes, receipts and proofs carry a 62-bit `assetId`, not the mint, and a second mint with the same id can be made on purpose. Call `audrenAssetVaultHoldsMint` with the pool's vault account before showing an amount under a token's name. The calls that verify receipts, view keys, bundles and Proof Permissions require the same account (`assetVaultData` / `assetVaults`) and accept nothing without it.

## Verifying a Proof Permission (relying party)

State your own terms; every term you do not state is the strict default (mainnet-beta, canonical program, epoch `0`, live snapshot, single-use requests, proofs valid for at most one hour). `audrenVerifyMode3Presentation` compares the grant with them before it reads the proof, and takes the current slot and time from you, never from the presenter:

```kotlin
val terms = FfiGrantExpectations(mintBytes = ByteArray(32), minAmount = 1_000_000_000uL, recipient = "desk.example")
```

The call keeps no state. When `ok`, insert all `useKeys` of the verdict in one transaction into a table with a unique key **before** granting anything, and refuse when one is already there: the use was spent before, or on another server. Pass the stored keys of the grant back as `usedKeys`, so that `maxUses` counts on. A live snapshot may be at most `3,000` slots old unless you pass `maxSnapshotAgeSlots`.

Runnable versions of both snippets: [`audren-xyz/examples`](https://github.com/audren-xyz/examples) `kotlin/`.
