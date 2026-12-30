package xyz.audren.sdk

import java.io.File
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

// The examples of `README.md`, compiled. `readmeShowsThisCode` fails when the two differ.

fun shouldReadAgain(
    error: AudrenFfiException, poolAtRead: ByteArray, poolNow: ByteArray, cfgAtRead: ByteArray, cfgNow: ByteArray, attempt: Int,
): Boolean {
    if (attempt >= 4 || (poolNow.contentEquals(poolAtRead) && cfgNow.contentEquals(cfgAtRead))) return false
    return error is AudrenFfiException.InconsistentSnapshot ||
        error is AudrenFfiException.StaleSnapshot ||
        error is AudrenFfiException.MalformedAccount
}

class ReadmeTest {
    private val programId = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt"
    private val seed = ByteArray(32) { 1 }

    @Test
    fun payingSomebody() {
        fun readAccount(address: String): FfiAccount? = null
        val recipient = audrenWalletFromSeed(ByteArray(32) { 2 }).fullAddress
        val amount = 5_000uL
        val assetId = audrenDeriveAssetId(FfiAsset(mintBytes = ByteArray(32), decimals = 9u))

        val entry = audrenRecipientDirectoryEntry(recipient, programId)?.let { readAccount(it) }  // null when there is no such account
        val keys = audrenRecipientKeys(recipient, programId, "mainnet-beta", entry)
        val payment = audrenSendFirstContact(seed, programId, "mainnet-beta", 0u, keys, amount, assetId)

        assertContentEquals(audrenHashNote(keys.ownerPk, payment.rho, amount, assetId), payment.commitment)
    }

    @Test
    fun spendingCard() {
        val terms = FfiCardTerms(
            programId = programId, cluster = "mainnet", assetKind = 0u, mintBytes = ByteArray(32), reclaimDest = programId, inactivitySlots = 0uL,
        )
        val storedNextTap: UShort = 3u
        val shop = programId
        val currentSlot = 1_000uL

        val card = audrenCardDerive(seed, terms)  // a new Card
        val proof = audrenCardSignTap(
            seed, card.cardNumber, terms, storedNextTap,
            FfiCardTap(leafIdx = storedNextTap, recipient = shop, amount = 5_000_000uL, expirySlot = currentSlot + 150uL),
        )

        assertEquals(896, proof.size)
    }

    @Test
    fun termsOfAProofOfHoldings() {
        val terms = FfiGrantExpectations(
            asset = FfiAsset(mintBytes = ByteArray(32), decimals = 9u), minAmount = 1_000_000_000uL, recipient = "desk.example",
        )

        assertNull(terms.programId)
    }

    @Test
    fun readingAgain() {
        val old = byteArrayOf(1)
        val new = byteArrayOf(2)
        fun again(error: AudrenFfiException, poolNow: ByteArray, attempt: Int = 0) = shouldReadAgain(error, old, poolNow, old, old, attempt)
        val moved = AudrenFfiException.InconsistentSnapshot("")
        assertTrue(again(moved, new))
        assertFalse(again(moved, old))
        assertFalse(again(moved, new, attempt = 4))
        assertFalse(again(AudrenFfiException.InvalidInput(""), new))
    }

    @Test
    fun readmeShowsThisCode() {
        fun lines(text: String) = text.lines().map(String::trim).filter(String::isNotEmpty).joinToString("\n")
        val readme = File("README.md").readText()
        val code = lines(File("src/test/kotlin/xyz/audren/sdk/ReadmeTest.kt").readText())
        val examples = readme.split("```kotlin\n").drop(1).map { it.substringBefore("```") }
        assertEquals(4, examples.size)
        for (example in examples) assertTrue(lines(example) in code, example)

        // Every name the text uses is one the package has.
        val names = File("src/main/kotlin/xyz/audren/sdk/audren_ffi.kt").readText().split(Regex("[^A-Za-z0-9_]+")).toSet()
        val used = readme.split("`").filter { Regex("[a-z][A-Za-z0-9]*|[A-Z_]+").matches(it) }
        assertTrue(used.size > 30)
        assertEquals(emptySet(), used.toSet() - names - "mainnet")
    }
}
