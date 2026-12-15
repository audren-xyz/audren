package xyz.audren.sdk

import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertEquals

class ConformanceTest {
    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun matchesCanonicalVectorsByteForByte() {
        val vecFile = File("../../spec/test-vectors.json").canonicalFile
        val v = JSONObject(vecFile.readText())

        val c = getProtocolConstants()
        assertEquals(1u.toUByte(), c.protocolVersion)
        assertEquals(31u, c.treeDepth)
        assertEquals(30u, c.imtDepth)

        val wallets = v.getJSONObject("wallets")
        val aliceV = wallets.getJSONObject("alice")
        val bobV = wallets.getJSONObject("bob")
        val aliceSeed = hexToBytes(aliceV.getString("master_seed_hex"))
        val bobSeed = hexToBytes(bobV.getString("master_seed_hex"))
        val alice = deriveWalletFromSeed(aliceSeed)
        val bob = deriveWalletFromSeed(bobSeed)

        assertEquals(aliceV.getString("spend_sk_hex"), bytesToHex(alice.spendSk))
        assertEquals(aliceV.getString("spend_pk_hex"), bytesToHex(alice.spendPk))
        assertEquals(aliceV.getString("compact_address"), alice.compactAddress)
        assertEquals(bobV.getString("full_address"), bob.fullAddress)

        val decC = decodeCompactAddress(bob.compactAddress)
        assertEquals(bytesToHex(bob.spendPk), bytesToHex(decC.spendPk))
        assertEquals(bytesToHex(bob.kemId), bytesToHex(decC.kemId))

        val bearerV = v.getJSONObject("bearer_link")
        val encodedBearer = bearerV.getString("encoded")
        val decB = decodeBearerLink(encodedBearer)
        assertEquals(bearerV.getString("bearer_seed_hex"), bytesToHex(decB.bearerSeed))
        assertEquals(encodedBearer, encodeBearerLink(decB))

        val pid = v.getString("program_id")
        val wsolMint = v.getString("wsol_mint")
        val pdas = v.getJSONObject("pdas")
        assertEquals(v.getString("wsol_asset_id_hex"), bytesToHex(deriveAssetId(wsolMint)))
        assertEquals(pdas.getJSONObject("pool").getString("address"), derivePoolPda(pid).address)
        assertEquals(pdas.getJSONObject("escrow_7").getString("address"), deriveEscrowPda(pid, 7u.toUByte()).address)
        assertEquals(pdas.getJSONObject("ledger_page_0").getString("address"), deriveLedgerPagePda(pid, 0u).address)
        assertEquals(pdas.getJSONObject("kem_page_0").getString("address"), deriveKemPagePda(pid, 0u).address)

        val p2 = v.getJSONObject("poseidon2_kb")
        assertEquals(p2.getString("sponge1_dom_pk_hex"), bytesToHex(poseidon2Sponge1(1u, alice.spendSk)))
        assertEquals(p2.getString("zero_level_31_hex"), bytesToHex(zeroCommitmentDigest(31u)))

        val xw = v.getJSONObject("xwing")
        val encap = xwingEncapsulateDeterministic(bob.xwingPk, hexToBytes(xw.getString("eseed_hex")))
        assertEquals(xw.getString("ciphertext_hex"), bytesToHex(encap.ciphertext))
        assertEquals(xw.getString("channel_ss_hex"), bytesToHex(encap.channelSs))
        assertEquals(bytesToHex(encap.sharedSecret), bytesToHex(xwingDecapsulate(bob.xwingSeed, encap.ciphertext)))

        val depV = v.getJSONObject("memos").getJSONObject("deposit")
        val aid = hexToBytes(v.getString("wsol_asset_id_hex"))
        val dep = encodeDepositMemoFfi(
            alice.selfSs,
            hexToBytes(depV.getString("dep_nonce_hex")),
            alice.spendPk,
            aid,
            depV.getLong("amount").toULong(),
            false,
        )
        assertEquals(depV.getString("memo21_hex"), bytesToHex(dep.memo21))
        assertEquals(depV.getString("commitment_hex"), bytesToHex(dep.commitment))

        val nf0 = computeNullifier(alice.nk, dep.commitment, 0u)
        assertEquals(depV.getString("nullifier_leaf0_hex"), bytesToHex(nf0))

        val cardV = v.getJSONObject("spending_card_lms_h10")
        val card = deriveSpendingCardFfi(aliceSeed, 0uL)
        assertEquals(cardV.getString("lms_root_hex"), bytesToHex(card.lmsRoot))
        assertEquals(cardV.getString("card_pda"), deriveCardPda(pid, card.lmsRoot, card.lmsI, card.recHash).address)
        val sig = lmsCardSignPay(
            card.cardSeed,
            card.lmsI,
            0u,
            cardV.getString("card_pda"),
            cardV.getString("src_ata"),
            cardV.getString("dst_ata"),
            cardV.getLong("pay_amount").toULong(),
            hexToBytes(cardV.getString("nonce_c_hex")),
        )
        val sigHash = MessageDigest.getInstance("SHA-256").digest(sig)
        assertEquals(cardV.getString("sig_sha256_hex"), bytesToHex(sigHash))

        val treesV = v.getJSONObject("trees")
        val imtRoot = computeImtRootAfterInserts(listOf(nf0, hexToBytes(treesV.getString("imt_nf1_hex"))))
        assertEquals(treesV.getString("imt_after_2_root_hex"), bytesToHex(imtRoot))
    }
}
