package xyz.audren.sdk

import org.json.JSONObject
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The bindings against `spec/test-vectors.json`, the file every Audren SDK is tested with. */
class ConformanceTest {
    private fun bytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    private fun fill(value: Int, size: Int = 32) = ByteArray(size) { value.toByte() }

    private fun utf8(text: String) = text.toByteArray(Charsets.UTF_8)

    private val vectors = JSONObject(File("../../spec/test-vectors.json").readText())
    private val interop = vectors.getJSONObject("interop")
    private val pid = vectors.getString("program_id")
    private val constants = audrenProtocolConstants()

    private val aliceVector = vectors.getJSONObject("wallets").getJSONObject("alice")
    private val bobVector = vectors.getJSONObject("wallets").getJSONObject("bob")
    private val aliceSeed = bytes(aliceVector.getString("master_seed_hex"))
    private val bobSeed = bytes(bobVector.getString("master_seed_hex"))
    private val alice = audrenWalletFromSeed(aliceSeed)
    private val bob = audrenWalletFromSeed(bobSeed)
    private val bobKeys = FfiReceivingKeys(bob.ownerPk, bob.xwingPk)

    private val sol = FfiAsset(mintBytes = ByteArray(32), decimals = 9u)
    private val wsol = FfiAsset(
        mintBytes = bytes("069b8857feab8184fb687f634618c035dac439dc1aeb3b5598a0f00000000001"),
        decimals = 9u,
    )
    private val wsolId = audrenDeriveAssetId(wsol)

    private val poseidon = vectors.getJSONObject("poseidon2_kb")
    private val rho0 = bytes(poseidon.getString("rho0_hex"))
    private val amount0 = poseidon.getLong("amount0").toULong()
    private val cm0 = audrenHashNote(alice.ownerPk, rho0, amount0, wsolId)

    /** `AssetVault` account of a token. */
    private fun assetVault(asset: FfiAsset): ByteArray {
        val d = ByteArray(288)
        utf8("AUDRVLT2").copyInto(d)
        audrenDeriveAssetId(asset).copyInto(d, 12)
        d[20] = if (asset.mintBytes.all { it == 0.toByte() }) 0 else 1
        d[21] = asset.decimals.toByte()
        d[27] = asset.attempt.toByte()
        asset.mintBytes.copyInto(d, 32)
        return d
    }

    /** `LeafPage` account whose first note is `commitment`. */
    private fun leafPage(commitment: ByteArray): ByteArray {
        val d = ByteArray(8_256)
        utf8("AUDRLFP2").copyInto(d)
        d[16] = 1
        commitment.copyInto(d, 64)
        return d
    }

    @Test
    fun walletsAndHashes() {
        assertEquals(2u.toUByte(), constants.protocolVersion)
        assertEquals(11u, constants.merkleDepth4ary)
        assertEquals(889_192_448u, constants.epochCapacity)
        assertEquals(30u, constants.imtDepth)
        assertEquals(64u, constants.imtShards)
        assertEquals(1024u.toUShort(), constants.cardMaxTaps)

        for ((wallet, vector) in listOf(alice to aliceVector, bob to bobVector)) {
            assertEquals(vector.getString("nk_hex"), hex(wallet.nk))
            assertEquals(vector.getString("owner_pk_hex"), hex(wallet.ownerPk))
            assertEquals(vector.getString("xwing_pk_hex"), hex(wallet.xwingPk))
            assertEquals(vector.getString("key_id_hex"), hex(wallet.keyId))
            assertEquals(vector.getString("full_address"), wallet.fullAddress)
            assertEquals(vector.getString("ivk_bech32"), wallet.ivkBech32)
        }
        // The wallet record carries no spend authority; the spend key only leaves through its dedicated export.
        val spendKey = audrenExportSpendKey(aliceSeed)
        assertEquals(aliceVector.getString("spend_sk_hex"), hex(spendKey))
        assertContentEquals(alice.ownerPk, audrenHashPk(spendKey, alice.nk))
        // What logs and string templates print holds no key.
        for (printed in listOf(alice.toString(), "$alice")) {
            assertTrue(printed.contains("<REDACTED>"))
            assertFalse(printed.contains(alice.ivkBech32))
        }

        // The text form of the viewing key carries a proof, which is checked when somebody presents it.
        val viewingKey = audrenExportFvk(aliceSeed)
        assertEquals(aliceVector.getString("fvk_bech32"), viewingKey)
        assertContentEquals(alice.fvk, audrenDecodeFvk(viewingKey))
        assertFailsWith<AudrenFfiException.InvalidInput> { audrenDecodeFvk(viewingKey.dropLast(1)) }

        assertEquals(poseidon.getString("cm0_hex"), hex(cm0))
        assertEquals(poseidon.getString("nf0_pos0_hex"), hex(audrenHashNullifier(alice.nk, rho0, 0u)))
        val assetIds = interop.getJSONArray("asset_ids")
        assertEquals(assetIds.getJSONObject(0).getString("asset_id_hex"), hex(audrenDeriveAssetId(sol)))
        assertEquals(assetIds.getJSONObject(1).getString("asset_id_hex"), hex(wsolId))
        for (i in 2 until assetIds.length()) {
            val a = assetIds.getJSONObject(i)
            val asset = FfiAsset(fill(1), a.getInt("decimals").toUByte(), a.getInt("attempt").toUByte())
            assertEquals(a.getString("asset_id_hex"), hex(audrenDeriveAssetId(asset)))
        }

        val pdas = vectors.getJSONObject("pdas")
        fun address(name: String) = pdas.getJSONObject(name).getString("address")
        val nf0 = bytes(poseidon.getString("nf0_pos0_hex"))
        val escrowSalt = bytes(vectors.getJSONObject("self_backup_and_defi").getString("escrow_salt_hex"))
        assertEquals(address("pool_config_0"), audrenPdaPoolConfig(pid, 0u).address)
        assertEquals(address("masp_pool_0"), audrenPdaMaspPool(pid, 0u).address)
        assertEquals(address("asset_vault_wsol"), audrenPdaAssetVault(pid, 0u, wsolId).address)
        assertEquals(address("leaf_page_0"), audrenPdaLeafPage(pid, 0u, 0u).address)
        assertEquals(address("nf_page_0"), audrenPdaNfPage(pid, 0u, 0u).address)
        assertEquals(address("memo_page_0"), audrenPdaMemoPage(pid, 0u, 0u).address)
        assertEquals(address("ct_page_0"), audrenPdaCtPage(pid, 0u, 0u).address)
        assertEquals(address("proof_state_42"), audrenPdaProofState(pid, bobVector.getString("dir_owner"), 42uL).address)
        assertEquals(address("escrow_auth_nf0"), audrenPdaEscrowAuth(pid, 0u, nf0, escrowSalt).address)
    }

    @Test
    fun recipients() {
        val expected = interop.getJSONObject("receiving_keys")
        val wallet = audrenWalletFromSeed(fill(1))
        val keys = FfiReceivingKeys(wallet.ownerPk, wallet.xwingPk)
        val owner = expected.getString("solana_owner")
        val signature = bytes(expected.getString("directory_signature_hex"))
        assertEquals(expected.getString("directory_text_mainnet"), audrenDirectoryText(owner, pid, "mainnet-beta", keys))
        assertTrue(audrenVerifyDirectorySignature(owner, pid, "mainnet-beta", keys, signature))
        assertFalse(audrenVerifyDirectorySignature(owner, pid, "devnet", keys, signature))
        assertFalse(audrenVerifyDirectorySignature(owner, pid, "mainnet-beta", bobKeys, signature))
        val short = audrenEncodeCompactAddress(wallet.keyId, owner)
        assertEquals(expected.getString("aud1"), short)
        assertEquals(owner, audrenDecodeCompactAddress(short).solanaOwner)

        // The directory entry as the program stores it.
        fun entry(keys: FfiReceivingKeys): FfiAccount {
            val d = ByteArray(1_360)
            utf8("AUDRSDR2").copyInto(d)
            val pda = audrenPdaStealthDir(pid, owner)
            assertEquals(pda.address, audrenRecipientDirectoryEntry(owner, pid))
            solanaOwnerBytes.copyInto(d, 8)
            keys.ownerPk.copyInto(d, 40)
            d[72] = 3 // active, X-Wing keys
            d[73] = pda.bump.toByte()
            signature.copyInto(d, 80)
            keys.xwingPk.copyInto(d, 144)
            return FfiAccount(pid, d)
        }
        for (recipient in listOf(owner, short)) {
            assertContentEquals(keys.ownerPk, audrenRecipientKeys(recipient, pid, "mainnet-beta", entry(keys)).ownerPk)
            // An RPC endpoint that answers with the keys of somebody else.
            val forged = assertFailsWith<AudrenFfiException.Recipient> { audrenRecipientKeys(recipient, pid, "mainnet-beta", entry(bobKeys)) }
            assertEquals("KeysNotGenuine", forged.code)
            assertEquals("NotRegistered", assertFailsWith<AudrenFfiException.Recipient> { audrenRecipientKeys(recipient, pid, "mainnet-beta") }.code)
        }
        // The long address holds the keys, so there is nothing to read.
        assertNull(audrenRecipientDirectoryEntry(wallet.fullAddress, pid))
        assertContentEquals(keys.xwingPk, audrenRecipientKeys(wallet.fullAddress, pid, "mainnet-beta").xwingPk)
        assertEquals("ViewingKey", assertFailsWith<AudrenFfiException.Recipient> { audrenRecipientDirectoryEntry(wallet.ivkBech32, pid) }.code)
    }

    /** Public key of the Ed25519 seed `fill(3)`. */
    private val solanaOwnerBytes = bytes("ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1")

    @Test
    fun paymentsAndBackups() {
        val xwing = vectors.getJSONObject("xwing_and_channels")
        val mail = bytes(xwing.getString("mail_1166_hex"))
        val received = audrenXwingReceive(bobSeed, mail, bytes(xwing.getString("cm_hex")))
        assertEquals(xwing.getLong("amount").toULong(), received.amount)
        assertEquals(xwing.getString("inv_ref_hex"), hex(received.invRef))
        // A mail only opens against the on-chain commitment it was paid into.
        assertFailsWith<AudrenFfiException> { audrenXwingReceive(bobSeed, mail, cm0) }

        // Every payment has its own keys.
        fun send() = audrenSendFirstContact(aliceSeed, pid, "mainnet-beta", 0u, bobKeys, 5_000uL, wsolId, utf8("INV-2026-01"))
        val first = send()
        val second = send()
        assertFalse(first.mail1166.contentEquals(second.mail1166) || first.salt11.contentEquals(second.salt11))
        assertEquals("INV-2026-01", audrenInvRefText(audrenXwingReceive(bobSeed, first.mail1166, first.commitment).invRef))
        assertTrue(first.toString().contains("<REDACTED>"))

        // The salt travels in the backup of the change note, so the seed alone finds the payment again.
        val change = audrenSelfBackupSeal(alice.fvk, 700uL, wsolId, first.salt11)
        assertContentEquals(first.salt11, audrenSelfBackupOpen(alice.fvk, change.viewTag, change.memo55, change.commitment).invRef)

        val backup = vectors.getJSONObject("self_backup_and_defi")
        val sealed = audrenSelfBackupSeal(
            alice.fvk, amount0, wsolId, bytes(backup.getString("sb_inv_ref_hex")), bytes(backup.getString("sb_nonce_hex")),
        )
        assertEquals(backup.getString("sb_memo55_hex"), hex(sealed.memo55))

        val swap = audrenDeriveDefiEphemeral(aliceSeed, bytes(backup.getString("defi_nonce_hex")))
        assertEquals(backup.getString("defi_rec_146_hex"), hex(swap.recBundle146))
        assertEquals(backup.getString("escrow_salt_hex"), hex(swap.escrowSalt))
        assertEquals(backup.getString("cancel_key_hex"), hex(swap.cancelKey))
        assertEquals(backup.getString("cancel_hash_hex"), hex(swap.cancelHash))

        val linkVector = interop.getJSONObject("claim_link")
        val link = audrenCreateSenderBearerLink(fill(1), pid, "mainnet-beta", 0u, 0uL, sol)
        assertEquals(linkVector.getString("link"), link.link)
        assertEquals(linkVector.getString("bearer_seed_hex"), hex(link.bearerSeed))
        // The link is funded with a sealed memo, not with the record's own `rho`, which nobody can find.
        val solId = audrenDeriveAssetId(sol)
        val funding = audrenSealBearerFundingMemo(link.bearerSeed, 500uL, solId)
        assertFalse(funding.rho.contentEquals(link.rho))
        assertContentEquals(funding.commitment, audrenHashNote(link.ownerPk, funding.rho, 500uL, solId))
        assertFailsWith<AudrenFfiException.InvalidInput> { audrenSealBearerFundingMemo(link.bearerSeed, 0uL, solId) }
        // Whoever has the link has the money: no record that holds one prints it.
        val discovered = FfiDiscoveredBearerLink(0uL, "claimable", link.link, link.bearerSeed, emptyList(), emptyList())
        for (printed in listOf(link.toString(), discovered.toString(), FfiSenderBearerScanResult(listOf(discovered), 1uL).toString())) {
            assertFalse(printed.contains(link.link), printed)
            assertTrue(printed.contains("<REDACTED>"), printed)
        }
    }

    @Test
    fun spendingCards() {
        val vector = vectors.getJSONObject("spending_card")
        val terms = FfiCardTerms(
            programId = pid, cluster = vector.getString("cluster"), assetKind = 1u, mintBytes = wsol.mintBytes,
            reclaimDest = vector.getString("reclaim_dest"), inactivitySlots = vector.getLong("inactivity_slots").toULong(),
        )
        val number = vector.getLong("card_number").toULong()
        val card = audrenCardDerive(aliceSeed, terms, number)
        assertEquals(vector.getString("card_id_hex"), hex(card.cardId))
        assertEquals(vector.getString("wots_root_hex"), hex(card.wotsRoot))
        assertEquals(vector.getString("hint_hex"), hex(card.hint))
        assertEquals(vector.getString("config_hash_hex"), hex(card.configHash))
        assertEquals(vector.getString("card_pda"), card.cardPda)
        assertEquals(vector.getString("card_ata"), card.cardAta)
        assertFalse(card.cardId.contentEquals(audrenCardDerive(aliceSeed, terms.copy(cluster = "devnet"), number).cardId))
        assertNotEquals(audrenCardDerive(aliceSeed, terms).cardNumber, audrenCardDerive(aliceSeed, terms).cardNumber)

        // Signing is deterministic for each payment, and a leaf below the stored counter signs nothing.
        fun tap(leaf: Int, amount: ULong) =
            FfiCardTap(leafIdx = leaf.toUShort(), recipient = vector.getString("merchant_ata"), amount = amount, expirySlot = 10_000uL)
        fun sign(storedNextTap: Int, tap: FfiCardTap) = audrenCardSignTap(aliceSeed, number, terms, storedNextTap.toUShort(), tap)
        val proof = sign(0, tap(0, 5_000_000uL))
        assertEquals(vector.getString("pay_tap0_proof_896_hex"), hex(proof))
        assertTrue(audrenCardVerifyTap(card.cardId, card.configHash, card.wotsRoot, tap(0, 5_000_000uL), proof))
        assertFalse(audrenCardVerifyTap(card.cardId, card.configHash, card.wotsRoot, tap(0, 5_000_001uL), proof))
        assertFailsWith<AudrenFfiException.StateException> { sign(1, tap(0, 5_000_000uL)) }
        assertFailsWith<AudrenFfiException.StateException> { sign(1, tap(0, 6_000_000uL)) }
        sign(1, tap(1, 6_000_000uL))

        // A fee to an account, and a payment that only one payer may submit. The program refuses both at once, so that is not
        // signed: it would use up the leaf for nothing.
        val withFee = tap(1, 5uL).copy(relayer = terms.reclaimDest, fee = 1uL)
        val bound = tap(1, 5uL).copy(relayer = pid, flags = 2u)
        for (accepted in listOf(withFee, bound)) {
            assertTrue(audrenCardVerifyTap(card.cardId, card.configHash, card.wotsRoot, accepted, sign(1, accepted)))
        }
        assertFailsWith<AudrenFfiException.InvalidInput> { sign(1, withFee.copy(flags = 2u)) }

        val rand16 = vectors.getJSONObject("card_signing_rand16")
        val r = rand16.getJSONObject("tap")
        val vectorTap = FfiCardTap(
            leafIdx = r.getString("leaf_idx").toUShort(), recipient = r.getString("recipient"), amount = r.getString("amount").toULong(),
            expirySlot = r.getString("expiry_slot").toULong(), relayer = r.getString("relayer"), fee = r.getString("fee").toULong(),
            flags = r.getString("flags").toUByte(),
        )
        assertFailsWith<AudrenFfiException.InvalidInput> { sign(0, vectorTap) }
        val s = rand16.getJSONObject("swap")
        val vectorSwap = FfiCardSwap(
            leafIdx = s.getString("leaf_idx").toUShort(), dstAta = s.getString("dst_ata"), routerProg = s.getString("router_prog"),
            maxIn = s.getString("max_in").toULong(), minOut = s.getString("min_out").toULong(),
            routerIxHash = bytes(s.getString("router_ix_hash_hex")), routerAccsHash = bytes(s.getString("router_accs_hash_hex")),
            expirySlot = s.getString("expiry_slot").toULong(), boundPayer = s.getString("bound_payer"), flags = s.getString("flags").toUByte(),
        )
        fun signSwap(swap: FfiCardSwap) = audrenCardSignSwap(aliceSeed, number, terms, 0u, swap)
        assertFailsWith<AudrenFfiException.InvalidInput> { signSwap(vectorSwap) }
        val swap = vectorSwap.copy(flags = 2u)
        val swapProof = signSwap(swap)
        assertTrue(audrenCardVerifySwap(card.cardId, card.configHash, card.wotsRoot, swap, swapProof))

        // The seed finds the Card among all accounts, and what it finds is enough to close it.
        fun account(wotsRoot: ByteArray): ByteArray {
            val d = ByteArray(constants.cardAccountSize.toInt())
            utf8("AUDRCRD2").copyInto(d)
            card.cardId.copyInto(d, 8)
            wotsRoot.copyInto(d, 40)
            d[72] = 1
            d[73] = 9
            d[76] = 3
            wsol.mintBytes.copyInto(d, 80)
            card.recoveryRoot.copyInto(d, 144)
            reclaimDestBytes.copyInto(d, 176)
            d[208] = terms.inactivitySlots.toByte()
            card.configHash.copyInto(d, 256)
            card.hint.copyInto(d, 288)
            return d
        }
        val lookAlike = account(fill(0x66))
        val found = audrenFindSpendingCards(aliceSeed, pid, terms.cluster, listOf(lookAlike, account(card.wotsRoot))).single()
        assertEquals(card.cardPda, found.card.cardPda)
        assertEquals(number, found.card.cardNumber)
        assertEquals(3u.toUShort(), found.accountNextTap)
        assertTrue(audrenFindSpendingCards(aliceSeed, pid, "devnet", listOf(account(card.wotsRoot))).isEmpty())
        val reclaim = audrenCardSignReclaim(aliceSeed, found.card.cardNumber, found.card.terms)
        assertEquals(vector.getString("reclaim_sig_576_hex"), hex(reclaim))
        assertTrue(audrenCardVerifyReclaim(card.cardId, card.configHash, card.recoveryRoot, terms.reclaimDest, reclaim))
    }

    /** The bytes of `reclaim_dest` in the `spending_card` vector. */
    private val reclaimDestBytes = fill(0x55)

    @Test
    fun whatBecameOfACardPayment() {
        val statuses = listOf(null, 7, 8, 9).map { audrenCardTapStatus(it?.toUShort(), 7u) }
        assertEquals(listOf("UNKNOWN", "NOT_LANDED", "LANDED", "UNKNOWN"), statuses.map { it.name })
    }

    @Test
    fun everySpellingOfAClusterGivesTheSameKeys() {
        val aliases = vectors.getJSONArray("cluster_aliases").map { it as JSONObject }
        assertTrue(aliases.size > 10)
        fun link(cluster: String) = audrenCreateSenderBearerLink(aliceSeed, pid, cluster, 0u, 0uL, sol).link
        for (alias in aliases) {
            val (input, canonical) = listOf("input", "canonical").map(alias::getString)
            assertEquals(canonical, audrenCanonicalClusterName(input))
            assertEquals(link(canonical), link(input), input)
        }
    }

    @Test
    fun swapTickets() {
        val keys = audrenDeriveDefiEphemeral(aliceSeed)
        fun ticket(epoch: Int, nf1: ByteArray): ByteArray {
            val d = ByteArray(constants.defiTicketSize.toInt())
            utf8("AUDRTKT2").copyInto(d)
            d[8] = epoch.toByte()
            d[32] = 42
            nf1.copyInto(d, 56)
            keys.defiNonce.copyInto(d, 344)
            keys.escrowSalt.copyInto(d, 480)
            keys.cancelHash.copyInto(d, 512)
            return d
        }
        val own = fill(0xAA)
        val all = listOf(ticket(0, fill(0xBB)), ticket(1, own), ByteArray(0), ticket(0, own))
        val found = audrenMatchDefiTickets(pid, 0u, all, listOf(own)).single()
        assertEquals(0u, found.ticket.epoch, "a ticket of another epoch never matches")
        assertEquals(42uL, found.ticket.expirySlot)
        assertEquals(audrenPdaDefiTicket(pid, 0u, own).address, found.ticketPda)
        assertEquals(audrenPdaEscrowAuth(pid, 0u, own, keys.escrowSalt).address, found.escrowAuthPda)
        // The seed and the ticket give the key that cancels the swap.
        assertContentEquals(keys.cancelKey, audrenDeriveDefiEphemeral(aliceSeed, found.ticket.defiNonce).cancelKey)
        assertFailsWith<AudrenFfiException.MalformedAccount>("an address that only holds lamports is not a ticket") {
            audrenParseDefiTicket(ByteArray(0))
        }
        // A ledger read reports its cause by exception type, never by message text.
        assertFailsWith<AudrenFfiException.MalformedAccount> { audrenPlanLedgerFetch(ByteArray(0), ByteArray(0)) }
    }

    @Test
    fun proofPermissionTerms() {
        // A relying party states three values (token, minimum, its own name); every other term defaults to the strict one. A
        // grant that differs is refused by code before the proof is read.
        val snapshot = FfiPermissionSnapshot(1uL, 0u, 0u, ByteArray(32), emptyList())
        val grant = FfiPermissionGrant(
            grantId = fill(9), cluster = "mainnet-beta", programId = pid, epoch = 0u, recipient = "desk.example", purpose = "Eligibility",
            asset = sol, minAmount = 1_000uL, validFromSec = 0uL, validUntilSec = null, cadenceSec = 0uL, maxUses = null, proofTtlSec = 300uL,
            historicalSnapshot = null, singleUse = true, revokedAtSec = null,
        )
        val issued = FfiPermissionRequestTerms(fill(8), 0uL, 0uL, 0uL, 300uL)
        val placeholder = FfiMode3Presentation(
            FfiPermissionRequest(fill(9), fill(8), 0uL, 0uL, 0uL, 300uL, snapshot),
            FfiMode3Proof(
                suiteId = 0u, programId = pid, epoch = 0u, expiresAtSlot = 0uL, verifierId = ByteArray(0), scopeId = 1u,
                proof = ByteArray(0), nf1 = ByteArray(0), nf2 = null, cmSurplus = ByteArray(0), imtShard1 = 0u,
                imtNextIdx1 = 0u, imtWitness1 = ByteArray(0), imtShard2 = null, imtNextIdx2 = null, imtWitness2 = null,
                threshold = 0uL, assetId = ByteArray(0), challenge = ByteArray(0),
            ),
        )
        val desk = FfiGrantExpectations(asset = sol, minAmount = 1_000uL, recipient = "desk.example")
        fun code(grant: FfiPermissionGrant, desk: FfiGrantExpectations): String? =
            audrenVerifyMode3Presentation(desk, grant, issued, placeholder, ByteArray(0), emptyList(), ByteArray(0), null, 1uL, 1uL).code
        assertEquals("ClusterMismatch", code(grant.copy(cluster = "devnet"), desk))
        assertEquals("MinAmountMismatch", code(grant.copy(minAmount = 999uL), desk))
        assertEquals("MintMismatch", code(grant.copy(asset = sol.copy(decimals = 6u)), desk))
        assertEquals("TermsMismatch", code(grant.copy(proofTtlSec = 3_601uL), desk))
        assertEquals("TermsMismatch", code(grant.copy(singleUse = false), desk))
        assertEquals("HistoricalSnapshotUntrusted", code(grant.copy(historicalSnapshot = snapshot), desk))
        assertEquals("RecipientMismatch", code(grant, desk.copy(recipient = "rival.example")))
        assertEquals("ProgramMismatch", code(grant, desk.copy(programId = "11111111111111111111111111111111")))
        // A grant that meets every term gets past them; the placeholder proof is then refused as input.
        assertFailsWith<AudrenFfiException.InvalidInput> { code(grant, desk) }
    }

    @Test
    fun routes() {
        // Hashed with the flags the program sees: one account listed writable once and read-only twice is writable everywhere, the
        // authority is read-only, and an account the transaction marks writable is writable. The System Program is read-only
        // even when a route lists it writable: Solana never lets a transaction write it.
        val wsol = "So11111111111111111111111111111111111111112"
        val usdc = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
        val listed = listOf(
            FfiRouterAccount(wsol, true), FfiRouterAccount(wsol, false), FfiRouterAccount(pid, true),
            FfiRouterAccount(wsol, false), FfiRouterAccount(usdc, false), FfiRouterAccount("11111111111111111111111111111111", true),
        )
        val spec = audrenHashRouterSpec(utf8("route"), listed, listOf(usdc), pid)
        assertEquals(listOf(true, true, false, true, true, false), spec.accounts.map { it.isWritable })
        assertEquals(listed.map { it.pubkey }, spec.accounts.map { it.pubkey })
        assertEquals("c59e64c662b6ec84fc07de1bdb96bb174ac95089674d01a06573c7463be53d2d", hex(spec.routerAccsHash))
        assertEquals("8a84e406c08ac9594f47222406598f7598e15c55f8044b04813e28c9dee70976", hex(spec.routerIxHash))
        assertContentEquals(spec.routerAccsHash, audrenHashRouterSpec(utf8("route"), spec.accounts, emptyList(), pid).routerAccsHash)
    }

    @Test
    fun receiptsAndViewKeys() {
        val vector = interop.getJSONObject("payment_receipt")
        val token = FfiAsset(fill(1), decimals = 6u, attempt = 1u)
        val owner = audrenWalletFromSeed(fill(1)).ownerPk
        val rho = bytes(vector.getString("rho_hex"))
        val amount = vector.getString("amount").toULong()
        val key = audrenEncodeTxViewKey("mainnet-beta", pid, 0u, 7u, amount, token, owner, rho, utf8("INV-2026-01"), null)
        assertEquals(vector.getString("audtx1"), key)
        val decoded = audrenDecodeTxViewKey(key)
        assertEquals("mainnet-beta", decoded.cluster)
        assertEquals(amount, decoded.amount)
        assertEquals(1u.toUByte(), decoded.asset.attempt)
        assertEquals("INV-2026-01", audrenInvRefText(decoded.invRef))
        assertEquals("INV-1", audrenInvRefText(utf8("INV\u202E-1\n")))

        // Checked against the page the note is on. The verifier names the program and the cluster it read from.
        val customPid = "H5hM4fqRjygvCYXnp6dgFLgZ6o4uJ8Q9z7dAsTfapHmF"
        val devnetKey = audrenEncodeTxViewKey("devnet", customPid, 0u, 0u, 500uL, sol, alice.ownerPk, rho0, utf8("INV-Q4-01"), fill(0x55, 64))
        val page = leafPage(audrenDecodeTxViewKey(devnetKey).commitment)
        assertTrue(audrenVerifyTxViewKeyLeafPage(devnetKey, page, assetVault(sol), customPid, "devnet"))
        assertFalse(audrenVerifyTxViewKeyLeafPage(devnetKey, page, assetVault(sol), customPid, null), "the default is mainnet-beta")
        assertFalse(audrenVerifyTxViewKeyLeafPage(devnetKey, page, assetVault(sol), null, "devnet"), "another program must be named")
        assertFalse(audrenVerifyTxViewKeyLeafPage(devnetKey, page, ByteArray(0), customPid, "devnet"), "without its vault a token is unknown")

        // A receipt that adds up is not a payment. The note on the chain is.
        val receipt = FfiPaymentReceiptInput(0u, 0u, alice.ownerPk, rho0, amount0, wsol, ByteArray(0), cm0)
        val made = receipt.copy(amount = 9_000_000_000_000uL, commitment = audrenHashNote(alice.ownerPk, rho0, 9_000_000_000_000uL, wsolId))
        val paid = leafPage(cm0)
        assertTrue(audrenPaymentReceiptIsPreimageConsistent(made))
        assertFalse(audrenVerifyPaymentReceipt(made, paid, assetVault(wsol)))
        assertTrue(audrenVerifyPaymentReceipt(receipt, paid, assetVault(wsol)))
        assertFalse(audrenVerifyPaymentReceipt(receipt, ByteArray(0), assetVault(wsol)))
        assertFalse(audrenVerifyPaymentReceipt(receipt, paid, assetVault(token)))
        assertFalse(audrenVerifyPaymentReceipt(receipt, paid, ByteArray(0)))
        assertTrue(receipt.toString().contains("<REDACTED>"))

        // Which token an id is, according to the pool.
        val named = audrenAssetOfVault(assetVault(token), 0u, audrenDeriveAssetId(token))
        assertContentEquals(token.mintBytes, named?.mintBytes)
        assertEquals(token.decimals, named?.decimals)
        assertNull(audrenAssetOfVault(assetVault(token), 0u, wsolId))
        assertNull(audrenAssetOfVault(ByteArray(0), 0u, wsolId))
    }
}
