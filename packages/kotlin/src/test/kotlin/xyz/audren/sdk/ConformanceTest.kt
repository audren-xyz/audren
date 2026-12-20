package xyz.audren.sdk

import org.json.JSONObject
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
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

        assertEquals(aliceV.getString("spend_sk_hex"), bytesToHex(alice.spendSk))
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
        val sent = audrenXwingSendDeterministic(
            bob.ownerPk,
            bob.xwingPk,
            xw.getLong("amount").toULong(),
            wsolAsset,
            xwRef,
            hexToBytes(xw.getString("coins_hex")),
        )
        assertEquals(xw.getString("mail_1166_hex"), bytesToHex(sent.mail1166))
        val rec = audrenXwingReceive(bobSeed, sent.mail1166, sent.commitment)
        assertEquals(xw.getLong("amount").toULong(), rec.amount)
        assertEquals(xw.getString("inv_ref_hex"), bytesToHex(rec.invRef))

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

        // Verify mobile DeFi ticket candidate derivation parity
        val nfSample = ByteArray(32) { 0xAA.toByte() }
        val tktCands = audrenDeriveDefiTicketCandidates(pid, 0u, listOf(nfSample))
        assertEquals(1, tktCands.size)
        assertEquals(audrenPdaDefiTicket(pid, 0u, nfSample).address, tktCands[0].ticketPda)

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
        assertEquals("INV-2026-01", decTx.invRef.toString(Charsets.UTF_8))
        assertEquals(p2.getString("cm0_hex"), bytesToHex(decTx.commitment))
        val leafPage = ByteArray(8_256)
        "AUDRLFP1".toByteArray(Charsets.UTF_8).copyInto(leafPage, 0)
        leafPage[16] = 1
        decTx.commitment.copyInto(leafPage, 64)
        assertTrue(audrenVerifyTxViewKeyLeafPage(txViewKey, leafPage, null))
        leafPage[64] = (leafPage[64].toInt() xor 1).toByte()
        assertTrue(!audrenVerifyTxViewKeyLeafPage(txViewKey, leafPage, null))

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
        assertTrue(!audrenVerifyTxViewKeyLeafPage(fullFlagsKey, lpCustom, null))
        assertTrue(audrenVerifyTxViewKeyLeafPage(fullFlagsKey, lpCustom, customPid))
    }
}
