package xyz.audren.sdk

import org.json.JSONObject
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ConformanceTest {
    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun matchesCanonicalVectorsByteForByte() {
        val vecFile = File("../../spec/test-vectors.json").canonicalFile
        val v = JSONObject(vecFile.readText())

        val c = audrenProtocolConstants()
        assertEquals(1u.toUByte(), c.protocolVersion)
        assertEquals(11u, c.merkleDepth4ary)
        assertEquals(889_192_448u, c.epochCapacity)
        assertEquals(30u, c.imtDepth)
        assertEquals(1024u.toUShort(), c.cardMaxTaps)

        val wallets = v.getJSONObject("wallets")
        val aliceV = wallets.getJSONObject("alice")
        val bobV = wallets.getJSONObject("bob")
        val aliceSeed = hexToBytes(aliceV.getString("master_seed_hex"))
        val bobSeed = hexToBytes(bobV.getString("master_seed_hex"))
        val alice = audrenWalletFromSeed(aliceSeed)
        val bob = audrenWalletFromSeed(bobSeed)

        // The wallet record carries no spend authority; `spend_sk` only leaves through its dedicated export.
        val aliceSpendSk = audrenExportSpendKey(aliceSeed)
        assertEquals(aliceV.getString("spend_sk_hex"), bytesToHex(aliceSpendSk))
        assertContentEquals(alice.ownerPk, audrenHashPk(aliceSpendSk, alice.nk))
        // `toString()` (logs, string templates) is the redacted Rust formatter.
        for (printed in listOf(alice.toString(), "$alice")) {
            assertTrue(printed.contains("<REDACTED>"))
            assertFalse(printed.contains(alice.fvkBech32))
            assertFalse(printed.contains(alice.ivkBech32))
        }
        assertEquals(aliceV.getString("nk_hex"), bytesToHex(alice.nk))
        assertEquals(aliceV.getString("owner_pk_hex"), bytesToHex(alice.ownerPk))
        assertEquals(aliceV.getString("xwing_pk_hex"), bytesToHex(alice.xwingPk))
        assertEquals(aliceV.getString("full_address"), alice.fullAddress)
        assertEquals(aliceV.getString("fvk_bech32"), alice.fvkBech32)
        assertEquals(aliceV.getString("ivk_bech32"), alice.ivkBech32)
        assertEquals(bobV.getString("full_address"), bob.fullAddress)

        val compactAddr = bobV.getString("compact_address")
        val decC = audrenDecodeCompactAddress(compactAddr)
        assertEquals(bytesToHex(bob.ownerPk), bytesToHex(decC.ownerPk))
        assertEquals(compactAddr, audrenEncodeCompactAddress(decC.ownerPk, decC.dirOwner))

        val bearerV = v.getJSONObject("bearer")
        val decB = audrenDecodeBearerLink(bearerV.getString("link"))
        assertEquals(bearerV.getString("owner_pk_hex"), bytesToHex(decB.ownerPk))

        val pid = v.getString("program_id")
        val wsolAsset = hexToBytes(v.getJSONObject("assets").getString("wsol_asset_id_hex"))
        val pdas = v.getJSONObject("pdas")
        assertEquals(pdas.getJSONObject("pool_config_0").getString("address"), audrenPdaPoolConfig(pid, 0u).address)
        assertEquals(pdas.getJSONObject("masp_pool_0").getString("address"), audrenPdaMaspPool(pid, 0u).address)
        assertEquals(pdas.getJSONObject("root_hist_0").getString("address"), audrenPdaRootHist(pid, 0u).address)
        assertEquals(pdas.getJSONObject("checkpoint_ring_0").getString("address"), audrenPdaCheckpointRing(pid, 0u).address)
        assertEquals(pdas.getJSONObject("asset_vault_wsol").getString("address"), audrenPdaAssetVault(pid, 0u, wsolAsset).address)
        assertEquals(pdas.getJSONObject("vault_ata_wsol").getString("address"), audrenPdaVaultAta(pid, 0u, wsolAsset).address)
        assertEquals(pdas.getJSONObject("leaf_page_0").getString("address"), audrenPdaLeafPage(pid, 0u, 0u).address)
        assertEquals(pdas.getJSONObject("nf_page_0").getString("address"), audrenPdaNfPage(pid, 0u, 0u).address)
        assertEquals(pdas.getJSONObject("memo_page_0").getString("address"), audrenPdaMemoPage(pid, 0u, 0u).address)
        assertEquals(pdas.getJSONObject("ct_page_0").getString("address"), audrenPdaCtPage(pid, 0u, 0u).address)
        assertEquals(pdas.getJSONObject("proof_state_42").getString("address"), audrenPdaProofState(pid, bobV.getString("dir_owner"), 42uL).address)

        val p2 = v.getJSONObject("poseidon2_kb")
        val rho0 = hexToBytes(p2.getString("rho0_hex"))
        val amt0 = p2.getLong("amount0").toULong()
        val cm0 = audrenHashNote(alice.ownerPk, rho0, amt0, wsolAsset)
        assertEquals(p2.getString("cm0_hex"), bytesToHex(cm0))
        val nf0 = audrenHashNullifier(alice.nk, rho0, 0u)
        assertEquals(p2.getString("nf0_pos0_hex"), bytesToHex(nf0))

        val xw = v.getJSONObject("xwing_and_channels")
        val xwRef = hexToBytes(xw.getString("inv_ref_hex"))
        val xwAmount = xw.getLong("amount").toULong()
        val sent = audrenXwingSend(
            bob.ownerPk,
            bob.xwingPk,
            xwAmount,
            wsolAsset,
            xwRef,
            hexToBytes(xw.getString("coins_hex")),
        )
        assertEquals(xw.getString("mail_1166_hex"), bytesToHex(sent.mail1166))
        val rec = audrenXwingReceive(bobSeed, sent.mail1166, sent.commitment)
        assertEquals(xwAmount, rec.amount)
        assertEquals(xw.getString("inv_ref_hex"), bytesToHex(rec.invRef))
        // A mail only opens against the on-chain commitment it was paid into.
        assertFailsWith<AudrenFfiException> { audrenXwingReceive(bobSeed, sent.mail1166, cm0) }
        // Default coins are fresh OS randomness: two mails never share a KEM ciphertext, key or nonce.
        val rndA = audrenXwingSend(bob.ownerPk, bob.xwingPk, xwAmount, wsolAsset, xwRef, null)
        val rndB = audrenXwingSend(bob.ownerPk, bob.xwingPk, xwAmount, wsolAsset, xwRef, null)
        assertFalse(rndA.mail1166.contentEquals(rndB.mail1166))
        assertEquals(xwAmount, audrenXwingReceive(bobSeed, rndA.mail1166, rndA.commitment).amount)

        val sbV = v.getJSONObject("self_backup_and_defi")
        val sbRef = hexToBytes(sbV.getString("sb_inv_ref_hex"))
        val sb = audrenSelfBackupSeal(
            alice.fvkBech32,
            amt0,
            wsolAsset,
            sbRef,
            hexToBytes(sbV.getString("sb_nonce_hex")),
        )
        assertEquals(sbV.getString("sb_memo55_hex"), bytesToHex(sb.memo55))
        assertEquals(amt0, audrenSelfBackupOpen(alice.fvkBech32, sb.viewTag, sb.memo55, sb.commitment).amount)
        val sbRndA = audrenSelfBackupSeal(alice.fvkBech32, amt0, wsolAsset, sbRef, null)
        val sbRndB = audrenSelfBackupSeal(alice.fvkBech32, amt0, wsolAsset, sbRef, null)
        assertFalse(sbRndA.rho.contentEquals(sbRndB.rho))

        val cardV = v.getJSONObject("spending_card")
        val wsolMintBytes = byteArrayOf(
            6, 155.toByte(), 136.toByte(), 87, 254.toByte(), 171.toByte(), 129.toByte(), 132.toByte(),
            251.toByte(), 104, 127, 99, 70, 24, 192.toByte(), 53,
            218.toByte(), 196.toByte(), 57, 220.toByte(), 26, 235.toByte(), 59, 85,
            152.toByte(), 160.toByte(), 240.toByte(), 0, 0, 0, 0, 1,
        )
        val cder = audrenCardDerive(pid, aliceSeed, 0uL, 1u.toUByte(), wsolMintBytes, cardV.getString("reclaim_dest"), 200uL)
        assertEquals(cardV.getString("card_pda"), cder.cardPda)
        assertEquals(cardV.getString("card_ata"), cder.cardAta)
        assertEquals(cardV.getString("wots_root_hex"), bytesToHex(cder.wotsRoot))
        val recSig = audrenCardSignReclaim(pid, aliceSeed, 0uL, 1u.toUByte(), wsolMintBytes, cardV.getString("reclaim_dest"), 200uL)
        assertEquals(cardV.getString("reclaim_sig_576_hex"), bytesToHex(recSig))
        assertTrue(audrenCardVerifyReclaim(cder.cardId, cder.cardPda, cder.recoveryRoot, cardV.getString("reclaim_dest"), recSig))

        // Cold reclaim of a card found on chain: the call derives the address itself, and signs (the
        // same bytes as above) only for the wallet's own card on the card's own cluster.
        fun cardAccount(wotsRoot: ByteArray): ByteArray {
            val d = ByteArray(288)
            "AUDRCRD1".toByteArray(Charsets.UTF_8).copyInto(d, 0)
            cder.cardId.copyInto(d, 8)
            wotsRoot.copyInto(d, 40)
            d[72] = 1
            wsolMintBytes.copyInto(d, 80)
            cder.recoveryRoot.copyInto(d, 144)
            ByteArray(32) { 0x55 }.copyInto(d, 176) // reclaim_dest
            d[208] = 200.toByte()
            audrenPdaCardAta(pid, cder.cardPda).bytes.copyInto(d, 224)
            cder.configHash.copyInto(d, 256)
            return d
        }
        val ownCard = cardAccount(cder.wotsRoot)
        assertEquals(cder.cardPda, audrenMatchCardAccount(aliceSeed, ownCard, "mainnet-beta", 8uL)?.cardPda)
        assertContentEquals(recSig, audrenCardSignColdReclaim(aliceSeed, ownCard, cder.cardPda, "mainnet-beta"))
        assertEquals(null, audrenMatchCardAccount(aliceSeed, ownCard, "devnet", 8uL))
        assertFailsWith<AudrenFfiException.InvalidInput>("a mainnet card number is refused on devnet") {
            audrenMatchCardAccount(aliceSeed, ownCard, "devnet", 8uL, listOf(0uL))
        }
        assertFailsWith<AudrenFfiException>("a devnet flow must not produce a signature that a mainnet card accepts") {
            audrenCardSignColdReclaim(aliceSeed, ownCard, cder.cardPda, "devnet")
        }
        assertFailsWith<AudrenFfiException>("another address is not the wallet's card") {
            audrenCardSignColdReclaim(aliceSeed, ownCard, cder.cardAta, "mainnet-beta")
        }
        assertFailsWith<AudrenFfiException> {
            audrenCardSignColdReclaim(aliceSeed, cardAccount(ByteArray(32) { 0x66 }), cder.cardPda, "mainnet-beta")
        }
        assertFailsWith<AudrenFfiException.InvalidInput>("signing for an unchecked address is refused") {
            audrenCardSignColdReclaimFast(ByteArray(32) { 1 }, cder.cardId, cder.cardPda, cardV.getString("reclaim_dest"))
        }

        // A bearer link string is spend authority: it must not appear when the record, or a result
        // that contains it, is printed.
        val bearer = audrenCreateSenderBearerLink(aliceSeed, pid, "mainnet-beta", 0u, 0uL, ByteArray(32))
        assertTrue(bearer.link.startsWith("audb1"))
        // The link is funded with a sealed memo, not with the record's own `rho`, which nobody can find.
        val solAsset = audrenDeriveAssetId(ByteArray(32))
        val funding = audrenSealBearerFundingMemo(bearer.bearerSeed, 500uL, solAsset)
        assertFalse(funding.rho.contentEquals(bearer.rho))
        assertEquals(55, funding.memo55.size)
        assertEquals(bytesToHex(funding.commitment), bytesToHex(audrenHashNote(bearer.ownerPk, funding.rho, 500uL, solAsset)))
        assertFailsWith<AudrenFfiException.InvalidInput> { audrenSealBearerFundingMemo(bearer.bearerSeed, 0uL, solAsset) }
        val discovered = FfiDiscoveredBearerLink(0uL, "claimable", bearer.link, bearer.bearerSeed, emptyList(), emptyList())
        val scanResult = FfiSenderBearerScanResult(listOf(discovered), 1uL, false)
        for (printed in listOf(bearer.toString(), discovered.toString(), scanResult.toString(), listOf(discovered).toString())) {
            assertFalse(printed.contains(bearer.link), printed)
            assertTrue(printed.contains("<REDACTED>"), printed)
        }

        // Card taps: the canonical vector proof verifies, signing is deterministic per payment, and a
        // leaf below the host-persisted counter is refused.
        val merchantAta = cardV.getString("merchant_ata")
        assertTrue(
            audrenCardVerifyTap(
                cder.cardId, cder.cardPda, cder.wotsRoot, 0u.toUShort(), 10_000uL, merchantAta, null,
                5_000_000uL, 0uL, 0u.toUByte(), hexToBytes(cardV.getString("pay_tap0_proof_896_hex")),
            ),
        )
        fun signTap(persistedNextTap: Int, leafIdx: Int, amount: ULong): ByteArray =
            audrenCardSignTap(
                pid, aliceSeed, 0uL, 1u.toUByte(), wsolMintBytes, cardV.getString("reclaim_dest"), 200uL,
                persistedNextTap.toUShort(), leafIdx.toUShort(), merchantAta, null, amount, 0uL, 0u.toUByte(), 10_000uL,
            )
        val tap = signTap(0, 0, 5_000_000uL)
        assertContentEquals(tap, signTap(0, 0, 5_000_000uL), "identical retry must return the identical one-time signature")
        assertTrue(
            audrenCardVerifyTap(
                cder.cardId, cder.cardPda, cder.wotsRoot, 0u.toUShort(), 10_000uL, merchantAta, null,
                5_000_000uL, 0uL, 0u.toUByte(), tap,
            ),
        )
        assertFailsWith<AudrenFfiException> { signTap(1, 0, 5_000_000uL) }
        assertFailsWith<AudrenFfiException> { signTap(1, 0, 6_000_000uL) }
        signTap(1, 1, 6_000_000uL)

        // Cross-language `card_signing_rand16` vector: the signing randomness (first 16 bytes of the
        // 896 B proof) must equal the pinned bytes in every SDK.
        val r16 = v.getJSONObject("card_signing_rand16")
        val r16Tap = r16.getJSONObject("tap")
        val r16Swap = r16.getJSONObject("swap")
        assertEquals(r16Tap.getString("card_id_hex"), bytesToHex(cder.cardId))
        val tapLeaf = r16Tap.getString("leaf_idx").toUShort()
        val vecTap = audrenCardSignTap(
            pid, aliceSeed, 0uL, 1u.toUByte(), wsolMintBytes, cardV.getString("reclaim_dest"), 200uL,
            tapLeaf, tapLeaf, r16Tap.getString("recipient"), r16Tap.getString("relayer"),
            r16Tap.getString("amount").toULong(), r16Tap.getString("fee").toULong(), r16Tap.getString("flags").toUByte(),
            r16Tap.getString("expiry_slot").toULong(),
        )
        assertEquals(r16Tap.getString("rand16_hex"), bytesToHex(vecTap.copyOfRange(0, 16)))
        val swapLeaf = r16Swap.getString("leaf_idx").toUShort()
        val vecSwap = audrenCardSignSwap(
            pid, aliceSeed, 0uL, 1u.toUByte(), wsolMintBytes, cardV.getString("reclaim_dest"), 200uL,
            swapLeaf, swapLeaf, r16Swap.getString("dst_ata"), r16Swap.getString("router_prog"), r16Swap.getString("bound_payer"),
            r16Swap.getString("max_in").toULong(), r16Swap.getString("min_out").toULong(), r16Swap.getString("flags").toUByte(),
            r16Swap.getString("expiry_slot").toULong(),
            hexToBytes(r16Swap.getString("router_ix_hash_hex")), hexToBytes(r16Swap.getString("router_accs_hash_hex")),
        )
        assertEquals(r16Swap.getString("rand16_hex"), bytesToHex(vecSwap.copyOfRange(0, 16)))

        // DeFi escrow tickets are parsed from account data and matched locally among ALL program tickets.
        val ticketSize = c.defiTicketSize.toInt()
        fun ticket(epoch: Int, nf1: ByteArray): ByteArray {
            val d = ByteArray(ticketSize)
            "AUDRTKT1".toByteArray(Charsets.UTF_8).copyInto(d, 0)
            d[8] = epoch.toByte()
            d[32] = 42
            nf1.copyInto(d, 56)
            return d
        }
        val nfSample = ByteArray(32) { 0xAA.toByte() }
        val parsedTicket = audrenParseDefiTicket(ticket(0, nfSample))
        assertContentEquals(nfSample, parsedTicket.nf1)
        assertEquals(42uL, parsedTicket.expirySlot)
        assertFailsWith<AudrenFfiException>("a lamport-only address is not a ticket") { audrenParseDefiTicket(ByteArray(0)) }
        val matched = audrenMatchDefiTickets(
            pid,
            0u,
            listOf(ticket(0, ByteArray(32) { 0xBB.toByte() }), ticket(1, nfSample), ByteArray(0), ticket(0, nfSample)),
            listOf(nfSample),
        )
        assertEquals(1, matched.size)
        assertEquals(0u, matched[0].ticket.epoch, "a ticket of another epoch never matches")
        assertEquals(audrenPdaDefiTicket(pid, 0u, nfSample).address, matched[0].ticketPda)
        assertEquals(audrenPdaEscrowAuth(pid, 0u, nfSample).address, matched[0].escrowAuthPda)

        // A ledger read reports its cause by exception type, never by message text.
        assertFailsWith<AudrenFfiException.MalformedAccount> { audrenPlanLedgerFetch(ByteArray(0), ByteArray(0)) }

        // Mode 3: a relying party states three values (token, minimum, its own identity); every other
        // term defaults to the strict one. A grant that differs is refused by code before the proof is read.
        val zero32 = ByteArray(32)
        val m3Snapshot = FfiPermissionSnapshot(1uL, 0u, 0u, zero32, emptyList())
        fun m3Grant(
            cluster: String = "mainnet-beta",
            minAmount: ULong = 1_000uL,
            ttl: ULong = 300uL,
            pinned: FfiPermissionSnapshot? = null,
            singleUse: Boolean = true,
        ) = FfiPermissionGrant(
            grantId = ByteArray(32) { 9 }, cluster = cluster, programId = pid, epoch = 0u,
            recipient = "desk.example", purpose = "Eligibility", mintBytes = zero32, minAmount = minAmount,
            validFromSec = 0uL, validUntilSec = null, cadenceSec = 0uL, maxUses = null, proofTtlSec = ttl,
            historicalSnapshot = pinned, singleUse = singleUse, revokedAtSec = null,
        )
        val m3Terms = FfiPermissionRequestTerms(ByteArray(32) { 8 }, 0uL, 0uL, 0uL, 300uL)
        val m3Placeholder = FfiMode3Presentation(
            FfiPermissionRequest(ByteArray(32) { 9 }, ByteArray(32) { 8 }, 0uL, 0uL, 0uL, 300uL, m3Snapshot),
            FfiMode3Proof(
                suiteId = 0u, programId = pid, epoch = 0u, expiresAtSlot = 0uL, verifierId = ByteArray(0), scopeId = 1u,
                proof = ByteArray(0), nf1 = ByteArray(0), nf2 = null, cmSurplus = ByteArray(0), imtShard1 = 0u,
                imtNextIdx1 = 0u, imtWitness1 = ByteArray(0), imtShard2 = null, imtNextIdx2 = null, imtWitness2 = null,
                threshold = 0uL, assetId = ByteArray(0), challenge = ByteArray(0),
            ),
        )
        val desk = FfiGrantExpectations(mintBytes = zero32, minAmount = 1_000uL, recipient = "desk.example")
        fun m3Code(grant: FfiPermissionGrant, terms: FfiGrantExpectations): String? =
            audrenVerifyMode3Presentation(terms, grant, m3Terms, m3Placeholder, ByteArray(0), emptyList(), ByteArray(0), null, 1uL, 1uL).code
        assertEquals("ClusterMismatch", m3Code(m3Grant(cluster = "devnet"), desk))
        assertEquals("MinAmountMismatch", m3Code(m3Grant(minAmount = 999uL), desk))
        assertEquals("TermsMismatch", m3Code(m3Grant(ttl = 3_601uL), desk))
        assertEquals("TermsMismatch", m3Code(m3Grant(singleUse = false), desk))
        assertEquals("HistoricalSnapshotUntrusted", m3Code(m3Grant(pinned = m3Snapshot), desk))
        assertEquals(
            "RecipientMismatch",
            m3Code(m3Grant(), FfiGrantExpectations(mintBytes = zero32, minAmount = 1_000uL, recipient = "rival.example")),
        )
        assertEquals(
            "ProgramMismatch",
            m3Code(
                m3Grant(),
                FfiGrantExpectations(
                    mintBytes = zero32, minAmount = 1_000uL, recipient = "desk.example",
                    programId = "11111111111111111111111111111111",
                ),
            ),
        )
        // A grant that meets every term gets past them; the placeholder proof is then refused as input.
        assertFailsWith<AudrenFfiException.InvalidInput> { m3Code(m3Grant(), desk) }

        // Router spec hashing over the flags the program sees: one account listed writable once and
        // read-only three times is writable everywhere, the authority is read-only everywhere, and an
        // account the transaction marks writable is writable. The System Program is read-only even when a
        // route lists it writable: Solana never lets a transaction write it.
        val wsol = "So11111111111111111111111111111111111111112"
        val usdc = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
        val systemProgram = "11111111111111111111111111111111"
        val listedRoute = listOf(
            FfiRouterAccount(wsol, true), FfiRouterAccount(wsol, false), FfiRouterAccount(pid, true),
            FfiRouterAccount(wsol, false), FfiRouterAccount(usdc, false), FfiRouterAccount(systemProgram, true),
        )
        val routerSpec = audrenHashRouterSpec("route".toByteArray(Charsets.UTF_8), listedRoute, listOf(usdc), pid)
        assertEquals(listOf(true, true, false, true, true, false), routerSpec.accounts.map { it.isWritable })
        assertEquals(listedRoute.map { it.pubkey }, routerSpec.accounts.map { it.pubkey })
        assertEquals("c59e64c662b6ec84fc07de1bdb96bb174ac95089674d01a06573c7463be53d2d", bytesToHex(routerSpec.routerAccsHash))
        assertEquals("8a84e406c08ac9594f47222406598f7598e15c55f8044b04813e28c9dee70976", bytesToHex(routerSpec.routerIxHash))
        val routerSpecAgain = audrenHashRouterSpec("route".toByteArray(Charsets.UTF_8), routerSpec.accounts, emptyList(), pid)
        assertContentEquals(routerSpec.routerAccsHash, routerSpecAgain.routerAccsHash)

        // Verify byte-for-byte cross-language Scoped Single-TX View Key (`audtx1...`) parity
        val expectedAudtx1 = "audtx1qyzqqqqqqqqqqqqqqqhkskgqqqqqqp5m3ptla2upsnakslmrgcvvqdw6csuacxht8d2e3g8sqqqqqqqpms05jzujyvssahylhel8gs9svw5k0rjk5v9usr6y9k4r42xdcar69ucttgkqu2jlgrvfwn23950n4yva7ffquftzf73hz8n9nkl7y66ffetz6v3sxgmz6vp3635nyx"
        val txViewKey = audrenEncodeTxViewKey(
            "mainnet-beta",
            pid,
            0u,
            0u,
            amt0,
            wsolMintBytes,
            alice.ownerPk,
            rho0,
            "INV-2026-01".toByteArray(Charsets.UTF_8),
            null,
        )
        assertEquals(expectedAudtx1, txViewKey)
        val decTx = audrenDecodeTxViewKey(txViewKey)
        assertEquals("mainnet-beta", decTx.cluster)
        assertEquals(amt0, decTx.amount)
        assertEquals("INV-2026-01", audrenInvRefText(decTx.invRef))
        assertEquals(p2.getString("cm0_hex"), bytesToHex(decTx.commitment))
        val leafPage = ByteArray(8_256)
        "AUDRLFP1".toByteArray(Charsets.UTF_8).copyInto(leafPage, 0)
        leafPage[16] = 1
        decTx.commitment.copyInto(leafPage, 64)
        // The chain names a token by a 62-bit id; the pool's vault for that id names the mint.
        fun vault(mint: ByteArray, asset: ByteArray = wsolAsset, kind: Byte = 1): ByteArray {
            val d = ByteArray(288)
            "AUDRVLT1".toByteArray(Charsets.UTF_8).copyInto(d, 0)
            asset.copyInto(d, 12)
            d[20] = kind
            mint.copyInto(d, 32)
            return d
        }
        assertTrue(audrenVerifyTxViewKeyLeafPage(txViewKey, leafPage, vault(wsolMintBytes), null, null))
        assertFalse(audrenVerifyTxViewKeyLeafPage(txViewKey, leafPage, vault(wsolMintBytes), null, "devnet"), "a mainnet key must not verify against another cluster")
        // Mode 1 receipt: preimage consistency is not verification; verification needs the on-chain leaf page.
        val receipt = FfiPaymentReceiptInput(0u, 0u, alice.ownerPk, rho0, amt0, wsolMintBytes, ByteArray(0), decTx.commitment)
        val fakeAmount = 9_000_000_000_000uL
        val fabricated = FfiPaymentReceiptInput(
            0u, 0u, alice.ownerPk, rho0, fakeAmount, wsolMintBytes, ByteArray(0),
            audrenHashNote(alice.ownerPk, rho0, fakeAmount, wsolAsset),
        )
        assertTrue(audrenPaymentReceiptIsPreimageConsistent(fabricated))
        assertFalse(audrenVerifyPaymentReceipt(fabricated, leafPage, vault(wsolMintBytes)))
        assertTrue(audrenVerifyPaymentReceipt(receipt, leafPage, vault(wsolMintBytes)))
        assertFalse(audrenVerifyPaymentReceipt(receipt, ByteArray(0), vault(wsolMintBytes)))
        assertTrue(audrenAssetVaultHoldsMint(vault(wsolMintBytes), 0u, wsolMintBytes))
        assertFalse(audrenVerifyPaymentReceipt(receipt, leafPage, vault(ByteArray(32) { 7 })))
        assertFalse(audrenVerifyPaymentReceipt(receipt, leafPage, ByteArray(0)))
        assertFalse(audrenVerifyTxViewKeyLeafPage(txViewKey, leafPage, ByteArray(0), null, null), "without its vault a token is not confirmed")
        assertEquals("INV-1", audrenInvRefText("INV\u202E-1\n".toByteArray(Charsets.UTF_8)))
        assertTrue(receipt.toString().contains("<REDACTED>"))
        leafPage[64] = (leafPage[64].toInt() xor 1).toByte()
        assertFalse(audrenVerifyTxViewKeyLeafPage(txViewKey, leafPage, vault(wsolMintBytes), null, null))

        // Full-flags Native SOL + short 9-byte invRef + HAS_TX_SIG + HAS_CUSTOM_PID parity & C1 default-program pinning
        val expectedFullFlags = "audtx1qywsqqqqqqqqqqqqqpju68gqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqms05jzujyvssahylhel8gs9svw5k0rjk5v9usr6y9k4r42xdcar69ucttgkqu2jlgrvfwn23950n4yva7ffquftzf73hz8n9nkl7y66ffetz65f595crzqqq2424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424240wamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwaccs40l5"
        val customPid = "H5hM4fqRjygvCYXnp6dgFLgZ6o4uJ8Q9z7dAsTfapHmF"
        val fullFlagsKey = audrenEncodeTxViewKey(
            "devnet",
            customPid,
            0u,
            0u,
            500_000_000uL,
            ByteArray(32),
            alice.ownerPk,
            rho0,
            "INV-Q4-01".toByteArray(Charsets.UTF_8),
            ByteArray(64) { 0x55 },
        )
        assertEquals(expectedFullFlags, fullFlagsKey)
        val decFull = audrenDecodeTxViewKey(fullFlagsKey)
        val lpCustom = ByteArray(8_256)
        "AUDRLFP1".toByteArray(Charsets.UTF_8).copyInto(lpCustom, 0)
        lpCustom[16] = 1
        decFull.commitment.copyInto(lpCustom, 64)
        val solVault = vault(ByteArray(32), audrenDeriveAssetId(ByteArray(32)), 0)
        assertFalse(audrenVerifyTxViewKeyLeafPage(fullFlagsKey, lpCustom, solVault, null, "devnet"))
        assertFalse(audrenVerifyTxViewKeyLeafPage(fullFlagsKey, lpCustom, solVault, customPid, null), "a devnet key must fail the default mainnet-beta expectation")
        assertTrue(audrenVerifyTxViewKeyLeafPage(fullFlagsKey, lpCustom, solVault, customPid, "devnet"))
    }
}
