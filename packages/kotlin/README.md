# AudrenSDK for Kotlin (`xyz.audren.sdk`, Android / JVM 21)

Optional native Kotlin SDK for **Audren** (`v1.0.0`, `PROTOCOL_VERSION = 1`), generated via UniFFI `0.32.2` over `audren-ffi`: `73` functions, `40` records (the `12` that carry secrets print `<REDACTED>`), and one exception type with `7` subclasses. Provides private Vault wallets, authenticated ledger recovery from caller-supplied Solana account data (note commitments checked against the `MaspPool` roots, spent nullifiers against the `ImtShard` roots), encrypted Contact Channels, Everyday Spending Cards, Mode 1 receipt and Mode 3 Proof Permission verification, and native local spend proofs. The SDK performs no network I/O: the host fetches accounts and passes their raw data.

```bash
cargo +1.97.1 build -p audren-ffi --release
(cd packages/kotlin && gradle test)
```

## Reading the ledger

`audrenPlanLedgerFetch(poolData, cfgData)` returns how many pages of each kind to fetch (it throws `PageBudgetExceeded` for a ledger above `maxPages`, by default `32,768` pages, before the host derives a single address); `audrenGmaRecoverWallet(masterSeed, ledger, maxChannelRotations)` checks the leaf and nullifier pages against the on-chain roots and returns the wallet's notes plus `floors`. Memo and mail pages (`CompactMemoPage`, `CiphertextPage`) have no on-chain commitment and are checked for structure and completeness only, so a dishonest endpoint can hide an incoming payment until you read from an honest one. Every read names its `epoch` (default `0`): accounts that report another epoch are refused, so an endpoint cannot answer with a different epoch's ledger. Store `floors` per `(cluster, program, epoch)` and pass it back as `FfiLedgerAccounts.floors` on the next read of that epoch: an endpoint then cannot serve an older snapshot. `audrenVerifySelectiveDisclosureBundle` takes and returns the same `floors` record.

A failed read throws an exception whose type names the cause: `MalformedAccount` (an account is not what its address must hold), `InconsistentSnapshot` (the accounts do not describe one chain state, e.g. a deposit landed between two reads) or `StaleSnapshot` (older than `floors`). Read again only when the `MaspPool` bytes changed since they were read, at most `4` attempts in total; when they did not change, the same read cannot succeed:

```kotlin
fun shouldReadAgain(error: AudrenFfiException, poolAtRead: ByteArray, poolNow: ByteArray, attempt: Int): Boolean {
    if (attempt >= 4 || poolNow.contentEquals(poolAtRead)) return false
    return error is AudrenFfiException.InconsistentSnapshot ||
        error is AudrenFfiException.StaleSnapshot ||
        error is AudrenFfiException.MalformedAccount
}
```

## Verifying a Proof Permission (relying party)

State your own terms; every term you do not state is the strict default (mainnet-beta, canonical program, epoch `0`, live snapshot, single-use requests, proofs valid for at most one hour). `audrenVerifyMode3Presentation` compares the grant with them before it reads the proof, and takes the current slot and time from you, never from the presenter:

```kotlin
val terms = FfiGrantExpectations(mintBytes = ByteArray(32), minAmount = 1_000_000_000uL, recipient = "desk.example")
```

Runnable versions of both snippets: [`audren-xyz/examples`](https://github.com/audren-xyz/examples) `kotlin/`.
