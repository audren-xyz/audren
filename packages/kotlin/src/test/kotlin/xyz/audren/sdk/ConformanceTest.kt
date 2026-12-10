package xyz.audren.sdk

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class ConformanceTest {
    private val wsolMintB58 = "So11111111111111111111111111111111111111112"
    private val wsolMintBytes = byteArrayOf(
        6, -101, -120, 87, -2, -85, -127, -124, -5, 104, 127, 99, 70, 24, -64, 53,
        -38, -60, 57, -36, 26, -21, 59, 85, -104, -96, -16, 0, 0, 0, 0, 1
    )

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    private fun u64Be32(x: Long): ByteArray = ByteArray(32).also { b ->
        for (i in 0 until 8) b[24 + i] = ((x ushr ((7 - i) * 8)) and 0xff).toByte()
    }

    @Test
    fun conformanceVectorsV2MatchSpec() {
        val specFile = File("../../spec/test-vectors.json").canonicalFile
        val v = JSONObject(specFile.readText())
        val pid = v.getString("program_id")

        assertEquals("audren-test-vectors/v2", v.getString("schema"))
        assertEquals("BLS12-381", v.getString("curve"))
        assertEquals(v.getInt("protocol_version").toUByte(), protocolVersion())
        assertEquals(pid, canonicalProgramId())
        assertEquals("https://gateway.audren.xyz", defaultGatewayUrl())
        assertEquals("https://devnet-gateway.audren.xyz", defaultDevnetGatewayUrl())
        assertTrue(jupiterCpiExcludedDexes().isNotEmpty())

        // 1. Keys, Subaccounts, FVK, Dual Bech32m Addresses (aud1 / audpq1), DeFi Sessions
        val aliceVec = v.getJSONObject("alice")
        val bobVec = v.getJSONObject("bob")
        val aliceSeed = hexToBytes(aliceVec.getString("seed_hex"))
        val bobSeed = hexToBytes(bobVec.getString("seed_hex"))
        val alice = deriveKeysFromSeed(aliceSeed)
        val bob = deriveKeysFromSeed(bobSeed)

        assertEquals(aliceVec.getString("spend_sk_hex"), bytesToHex(alice.spendSk))
        assertEquals(aliceVec.getString("spend_pk_hex"), bytesToHex(alice.spendPk))
        assertEquals(aliceVec.getString("nk_hex"), bytesToHex(alice.nk))
        assertEquals(aliceVec.getString("xwing_pk_hex"), bytesToHex(alice.xwingPk))
        assertEquals(aliceVec.getString("kem_key_hash_hex"), bytesToHex(alice.kemKeyHash))
        assertEquals(aliceVec.getString("short_address"), alice.shortAddress)
        assertEquals(aliceVec.getString("full_address"), alice.fullAddress)
        assertEquals(aliceVec.getString("self_memo_key_hex"), bytesToHex(deriveSelfMemoKey(alice.nk)))
        assertEquals(aliceVec.getString("decoy_key_hex"), bytesToHex(deriveDecoyKey(alice.nk)))

        assertEquals(bobVec.getString("short_address"), bob.shortAddress)
        assertEquals(bobVec.getString("full_address"), bob.fullAddress)
        assertTrue(isValidAudrenAddress(alice.shortAddress))
        assertTrue(isValidAudrenAddress(alice.fullAddress))
        assertFalse(isValidAudrenAddress(" " + alice.shortAddress))

        val decShort = decodeAudrenAddress(bob.shortAddress)
        assertEquals(bobVec.getString("spend_pk_hex"), bytesToHex(decShort.spendPk))
        assertEquals(bobVec.getString("kem_key_hash_hex"), bytesToHex(decShort.kemKeyHash))
        assertEquals(bob.shortAddress, encodeAudrenAddress(bob.spendPk, bob.kemKeyHash))

        val decFull = decodeAudrenFullAddress(bob.fullAddress)
        assertEquals(bobVec.getString("spend_pk_hex"), bytesToHex(decFull.spendPk))
        assertEquals(bobVec.getString("xwing_pk_hex"), bytesToHex(decFull.xwingPk))
        assertEquals(bobVec.getString("kem_key_hash_hex"), bytesToHex(decFull.kemKeyHash))
        assertEquals(bob.fullAddress, encodeAudrenFullAddress(bob.spendPk, bob.xwingPk))

        val sub1 = deriveSubaccountKeys(aliceSeed, 1u)
        val sub1Fvk = exportSubaccountFullViewingKey(aliceSeed, 1u)
        assertTrue(sub1.nk.contentEquals(sub1Fvk.nk))
        assertTrue(sub1.shortAddress != alice.shortAddress)

        val aliceFvk = exportFullViewingKey(aliceSeed)
        val bobFvk = exportFullViewingKey(bobSeed)
        assertTrue(aliceFvk.nk.contentEquals(alice.nk))

        val sessVec = v.getJSONObject("alice_defi_session_0")
        val sess0 = deriveDefiSessionKeypair(
            aliceSeed,
            "kamino",
            sessVec.getLong("session_index").toULong()
        )
        assertEquals(sessVec.getString("secret_seed_hex"), bytesToHex(sess0.secretKey))
        assertEquals(sessVec.getString("pubkey_b58"), sess0.pubkeyB58)

        // Secret-redacted toString() representations
        assertTrue(alice.toString().contains("<REDACTED>"))
        assertTrue(aliceFvk.toString().contains("<REDACTED>"))
        assertTrue(sess0.toString().contains("<REDACTED>"))
        assertFalse(alice.toString().contains(alice.spendSk.contentToString()))
        assertFalse(aliceFvk.toString().contains(aliceFvk.nk.contentToString()))
        assertFalse(sess0.toString().contains(sess0.secretKey.contentToString()))

        // 2. All 18 Canonical `audren_pq1_*` PDAs
        val p = v.getJSONObject("pdas")
        val poolId = p.getLong("pool_id").toUInt()
        val pageSeq = p.getLong("page_seq").toULong()
        val shardId = p.getInt("shard_id").toUByte()
        val nf = hexToBytes(p.getString("nullifier_hex"))
        val kemHash = hexToBytes(p.getString("kem_key_hash_hex"))
        val cpAGlobal = hexToBytes(p.getString("checkpoint_a_global_hex"))
        val cpSha = hexToBytes(p.getString("checkpoint_sha256_root_hex"))

        fun checkPda(actual: FfiPdaResult, key: String) {
            val exp = p.getJSONObject(key)
            assertEquals(exp.getString("address"), actual.address, "PDA mismatch for $key")
            assertEquals(exp.getInt("bump").toUByte(), actual.bump, "bump mismatch for $key")
        }
        checkPda(derivePoolPda(pid, poolId), "pool")
        checkPda(deriveVaultAuthPda(pid, poolId), "vault_auth")
        checkPda(deriveTreePda(pid, poolId), "tree")
        checkPda(deriveRentVaultPda(pid, poolId), "rent_vault")
        checkPda(deriveRootsPda(pid, poolId), "roots")
        checkPda(deriveBundlePda(pid, poolId, pageSeq), "bundle")
        checkPda(deriveSiblingPda(pid, poolId, pageSeq), "sibling")
        checkPda(deriveSubrootPda(pid, poolId, pageSeq), "subroot")
        checkPda(deriveMemoPda(pid, poolId, pageSeq), "memo")
        checkPda(deriveKemPda(pid, poolId, pageSeq), "kem")
        checkPda(deriveKemKeyRegistryPda(pid, kemHash), "kem_key_registry")
        checkPda(deriveNfPagePda(pid, poolId, pageSeq), "nf_page")
        checkPda(deriveNullifierPda(pid, poolId, nf), "nullifier")
        checkPda(deriveEscrowPda(pid, poolId, shardId), "escrow")
        checkPda(deriveUnwrapPda(pid, poolId, nf), "unwrap")
        checkPda(deriveGuardianPda(pid, poolId), "guardian")
        checkPda(deriveVaultGuardPda(pid, poolId, wsolMintB58), "vault_guard_wsol")
        checkPda(deriveRootCheckpointPda(pid, poolId, 0u, cpAGlobal, cpSha), "root_checkpoint")

        // 3. Poseidon2(t=3) BLS12-381 & Asset ID
        val posVec = v.getJSONObject("poseidon2")
        val perm012 = poseidon2PermT3Ffi(u64Be32(0), u64Be32(1), u64Be32(2))
        val expPerm = posVec.getJSONArray("perm_0_1_2_hex")
        for (i in 0 until 3) {
            assertEquals(expPerm.getString(i), bytesToHex(perm012[i]))
        }
        assertEquals(
            posVec.getString("hash3_1_2_3_hex"),
            bytesToHex(poseidon2Hash3Ffi(u64Be32(1), u64Be32(2), u64Be32(3)))
        )
        assertEquals(
            posVec.getString("asset_id_wsol_hex"),
            bytesToHex(deriveAssetIdBytes(wsolMintBytes))
        )

        // 4. CFRG X-Wing KEM, Recipient Memos, Self Memos, Constant-Shape Padding & Payment URI
        val xwVec = v.getJSONObject("xwing_memos")
        val eseed = hexToBytes(xwVec.getString("kem_eseed_hex"))
        val kemEnc = xwingEncapsulateDerandFfi(bob.xwingPk, eseed)
        assertEquals(xwVec.getString("kem_ct_hex"), bytesToHex(kemEnc.ciphertext))
        assertEquals(xwVec.getString("kem_ss_hex"), bytesToHex(kemEnc.sharedSecret))
        assertEquals(xwVec.getString("kem_id_hex"), bytesToHex(kemEnc.kemId))
        assertEquals(xwVec.getString("kem_id_hex"), bytesToHex(computeKemIdFfi(kemEnc.ciphertext)))
        assertEquals(
            xwVec.getString("kem_ss_hex"),
            bytesToHex(xwingDecapsulateFfi(bob.xwingSeed, kemEnc.ciphertext))
        )
        assertTrue(kemEnc.toString().contains("<REDACTED>"))

        val xwMemo = encryptNoteMemoDerandFfi(bob.fullAddress, 2_500_000uL, wsolMintB58, "INV-2026-V2", eseed)
        assertEquals(xwVec.getString("xwing_memo_entry_hex"), bytesToHex(xwMemo.memoEntry))
        assertEquals(xwVec.getString("xwing_stealth_owner_hex"), bytesToHex(xwMemo.stealthOwner))
        assertEquals(xwVec.getString("xwing_tweak_hex"), bytesToHex(xwMemo.tweak))
        assertEquals(xwVec.getString("xwing_blinding_hex"), bytesToHex(xwMemo.blinding))
        assertTrue(xwMemo.toString().contains("<REDACTED>"))

        val decXw = tryDecryptMemoEntryFfi(bobFvk, xwMemo.memoEntry, xwMemo.kemCt, false, false)
        assertNotNull(decXw)
        assertEquals(2_500_000uL, decXw.amount)
        assertTrue(decXw.mint.contentEquals(wsolMintBytes))
        assertTrue(decXw.toString().contains("<REDACTED>"))

        val decSelfVec = tryDecryptMemoEntryFfi(
            aliceFvk,
            hexToBytes(xwVec.getString("self_memo_entry_hex")),
            null,
            false,
            false
        )
        assertNotNull(decSelfVec)
        assertEquals(750_000uL, decSelfVec.amount)
        assertEquals(xwVec.getString("self_stealth_owner_hex"), bytesToHex(decSelfVec.stealthOwner))
        assertEquals(xwVec.getString("self_tweak_hex"), bytesToHex(decSelfVec.tweak))
        assertEquals(xwVec.getString("self_blinding_hex"), bytesToHex(decSelfVec.blinding))

        val padChange = encryptSelfChangeWithXwingPaddingFfi(alice.fullAddress, 333_000uL, wsolMintB58, null)
        val decPadChange = tryDecryptMemoEntryFfi(aliceFvk, padChange.memoEntry, padChange.kemCt, false, false)
        assertNotNull(decPadChange)
        assertEquals(333_000uL, decPadChange.amount)

        val builtUri = buildAudrenPaymentUri(
            FfiPaymentUriParams(bob.shortAddress, 1_500_000uL, wsolMintB58, "INV-2026-V2")
        )
        assertEquals(xwVec.getString("payment_uri"), builtUri)
        val parsedUri = parseAudrenPaymentUri(builtUri)
        assertEquals(bob.shortAddress, parsedUri.address)
        assertEquals(1_500_000uL, parsedUri.amount)

        val parsedPlusLit = parseAudrenPaymentUri("audren:${bob.shortAddress}?memo=INV+42")
        val parsedPlusEnc = parseAudrenPaymentUri("audren:${bob.shortAddress}?memo=INV%2B42")
        val parsedSpaceEnc = parseAudrenPaymentUri("audren:${bob.shortAddress}?memo=INV%2042")
        assertEquals("INV+42", parsedPlusLit.memo)
        assertEquals("INV+42", parsedPlusEnc.memo)
        assertEquals("INV 42", parsedSpaceEnc.memo)
        assertEquals(xwVec.getString("uri_plus_literal_payment_id_hex"), bytesToHex(parsedPlusLit.paymentId!!))
        assertEquals(xwVec.getString("uri_plus_encoded_payment_id_hex"), bytesToHex(parsedPlusEnc.paymentId!!))
        assertEquals(xwVec.getString("uri_space_encoded_payment_id_hex"), bytesToHex(parsedSpaceEnc.paymentId!!))
        assertEquals(
            xwVec.getString("uri_apostrophe_built"),
            buildAudrenPaymentUri(
                FfiPaymentUriParams(
                    address = bob.shortAddress,
                    amount = null,
                    mint = null,
                    memo = "INV'26",
                ),
            ),
        )
        assertFailsWith<Exception> {
            parseAudrenPaymentUri("audren:${bob.shortAddress}?memo=INV#frag")
        }
        assertEquals(1uL, parseAudrenPaymentUri("AuDrEn:${bob.shortAddress}?amount=1").amount)
        assertFailsWith<Exception> { parseAudrenPaymentUri(bob.shortAddress) }
        assertFailsWith<Exception> { parseAudrenPaymentUri("audren://${bob.shortAddress}") }
        assertFailsWith<Exception> { parseAudrenPaymentUri("audren:${bob.shortAddress}?") }
        assertFailsWith<Exception> { parseAudrenPaymentUri("audren:${bob.shortAddress}?amount=1&") }
        assertFailsWith<Exception> { parseAudrenPaymentUri("audren:${bob.shortAddress}?amount=+5") }
        assertFailsWith<Exception> { parseAudrenPaymentUri("audren:${bob.shortAddress}?amount=001") }
        val invalidUris = xwVec.getJSONArray("uri_invalid_cases")
        for (i in 0 until invalidUris.length()) {
            assertFailsWith<Exception> { parseAudrenPaymentUri(invalidUris.getString(i)) }
        }
        assertFailsWith<Exception> {
            buildAudrenPaymentUri(
                FfiPaymentUriParams(
                    address = bob.shortAddress,
                    amount = null,
                    mint = " $wsolMintB58 ",
                    memo = null,
                ),
            )
        }
        assertEquals(
            xwVec.getString("refund_blinding_hex"),
            bytesToHex(deriveRefundBlindingFfi(hexToBytes(xwVec.getString("refund_blinding_input_hex")))),
        )
        assertEquals(
            xwVec.getString("refund_mask_72_hex"),
            bytesToHex(deriveRefundMask72Ffi(hexToBytes(xwVec.getString("refund_mask_72_input_hex")))),
        )

        // 5. Context Hashes & Instruction Wire Parity
        val ctxVec = v.getJSONObject("context_and_instructions")
        val wsolAsset = hexToBytes(posVec.getString("asset_id_wsol_hex"))
        val memos2 = xwMemo.memoEntry + hexToBytes(xwVec.getString("self_memo_entry_hex"))

        val txPrivCtx = computeTransactCtxHashFfi(
            FfiTransactCtxHashParams(
                programId = pid,
                poolId = 0u,
                vkId = 0u,
                outputMask = 3u,
                kemMask = 1u,
                assetMode = 0u,
                unwrapWsol = false,
                recipientKey = ByteArray(32),
                relayerFeeKey = ByteArray(32),
                publicAssetId = ByteArray(32),
                publicAmountOut = 0uL,
                relayerFeeAmount = 0uL,
                memosBytes = memos2
            )
        )
        assertEquals(ctxVec.getString("transact_private_ctx_hex"), bytesToHex(txPrivCtx))

        val txPubCtx = computeTransactCtxHashFfi(
            FfiTransactCtxHashParams(
                programId = pid,
                poolId = 0u,
                vkId = 0u,
                outputMask = 0u,
                kemMask = 0u,
                assetMode = 1u,
                unwrapWsol = true,
                recipientKey = ByteArray(32) { 0x77.toByte() },
                relayerFeeKey = ByteArray(32) { 0x88.toByte() },
                publicAssetId = wsolAsset,
                publicAmountOut = 900_000uL,
                relayerFeeAmount = 10_000uL,
                memosBytes = ByteArray(0)
            )
        )
        assertEquals(ctxVec.getString("transact_public_ctx_hex"), bytesToHex(txPubCtx))

        val canaryCtx = computeSoundnessCanaryCtxFfi(pid, 0u, 0u)
        assertEquals(ctxVec.getString("canary_ctx_hex"), bytesToHex(canaryCtx))

        val openIx = buildOpenPageIx(pid, sess0.pubkeyB58, 3u, 0u, 1uL, 50_000uL)
        assertEquals(ctxVec.getString("open_page_memo_data_hex"), bytesToHex(openIx.data))

        val archiveIx = buildArchiveRootIx(pid, sess0.pubkeyB58, 0u, 0u, 1u, 0u, cpAGlobal, cpSha)
        assertEquals(ctxVec.getString("archive_root_data_hex"), bytesToHex(archiveIx.data))

        val regKemIx = buildRegisterKemKeyIx(pid, sess0.pubkeyB58, bob.xwingPk)
        assertEquals(1 + 1216, regKemIx.data.size)
        assertEquals(0x13.toByte(), regKemIx.data[0])
        val rotVkIx = buildUpdatePoolRotateVkIx(pid, sess0.pubkeyB58, 0u, 1u)
        assertEquals(0x17.toByte(), rotVkIx.data[0])
        assertEquals(9.toByte(), rotVkIx.data[5])
        assertEquals(600_000u, recommendedCuLimitFfi("rotate_vk"))
        assertEquals(35_000u, recommendedCuLimitFfi("archive_root"))
        var unknownCuFailed = false
        try {
            recommendedCuLimitFfi("unknown_kind")
        } catch (_: AudrenFfiException) {
            unknownCuFailed = true
        }
        assertTrue(unknownCuFailed)

        // 6. Portable Bearer Notes with PQ-Symmetric Memos (audren-bearer/v2)
        val bVec = v.getJSONObject("bearer")
        val bSecret = hexToBytes(bVec.getString("secret_hex"))
        assertEquals(bVec.getString("derived_seed_hex"), bytesToHex(deriveBearerSeedFfi(bSecret, 0u)))
        val bKeys = deriveBearerKeysFfi(bSecret)
        assertEquals(bVec.getString("short_address"), bKeys.shortAddress)
        assertEquals(bVec.getString("full_address"), bKeys.fullAddress)

        val bEncoded = encodeBearerNoteFfi(FfiEncodeBearerNoteParams(bSecret, 0u, 1uL, 2uL, "mainnet"))
        assertEquals(bVec.getString("encoded_note"), bEncoded)
        assertTrue(isValidBearerNoteFfi(bEncoded))
        val bUri = buildBearerClaimUriFfi(bEncoded, null)
        assertEquals(bVec.getString("claim_uri"), bUri)
        val bDecoded = decodeBearerNoteFfi(bUri)
        assertEquals(1uL, bDecoded.bundleIndex)
        assertEquals(2uL, bDecoded.memoIndex)
        assertTrue(bDecoded.toString().contains("<REDACTED>"))

        val bPages = planBearerInspectPagesFfi(bEncoded, pid, 1000uL, 1000uL)
        val expBPages = bVec.getJSONArray("inspect_bundle_pages")
        assertEquals((0 until expBPages.length()).map { expBPages.getString(it) }, bPages.addresses)
        val bSibs = planBearerInspectSiblingsFfi(bEncoded, pid, 0u, 500uL)
        val expBSibs = bVec.getJSONArray("inspect_sibling_pages")
        assertEquals((0 until expBSibs.length()).map { expBSibs.getString(it) }, bSibs.addresses)
        val bNfs = planBearerInspectNullifiersFfi(bEncoded, nf, pid, 0uL)
        val expBNfs = bVec.getJSONArray("inspect_nullifiers")
        assertEquals((0 until expBNfs.length()).map { expBNfs.getString(it) }, bNfs.addresses)
        val hrwDecoys = selectHrwPageDecoysFfi(
            deriveDecoyKey(alice.nk),
            "memo",
            42uL,
            0uL,
            64uL,
            listOf(3uL, 17uL),
            8u
        )
        val expHrw = bVec.getJSONArray("hrw_decoys_memo_8_of_64")
        assertEquals((0 until expHrw.length()).map { expHrw.getLong(it).toULong() }, hrwDecoys)

        // Cross-SDK BOM & C1 control paymentId formatting parity through native UniFFI bearer inspection
        val bearerSecret = ByteArray(32) { 0x33.toByte() }
        val pidCases = listOf(
            Pair("0xefbbbf", xwVec.getString("uri_bom_payment_id_formatted")),
            Pair("0xc285", xwVec.getString("uri_c1_payment_id_formatted")),
        )
        for ((rawPid, expectedDisp) in pidCases) {
            val prep = prepareBearerNoteFfi(bearerSecret, null, 100_000uL, wsolMintB58, rawPid)
            val encNote = encodeBearerNoteFfi(
                FfiEncodeBearerNoteParams(
                    secret = bearerSecret,
                    poolId = 0u,
                    bundleIndex = 0uL,
                    memoIndex = 0uL,
                    network = "mainnet",
                ),
            )
            val amtPos = u64Be32(100_000L)
            amtPos[15] = 0xD1.toByte()
            val leaf = poseidon2Hash3Ffi(prep.userPre, wsolAsset, amtPos)
            val bPage = ByteArray(10_240)
            "AUDQBN01".toByteArray(Charsets.US_ASCII).copyInto(bPage, 0)
            bPage[8] = 2
            bPage[10] = 1
            leaf.copyInto(bPage, 64)
            val mPage = ByteArray(9_824)
            "AUDQMM01".toByteArray(Charsets.US_ASCII).copyInto(mPage, 0)
            mPage[8] = 2
            mPage[10] = 1
            prep.memoEntry.copyInto(mPage, 64, 0, 2)
            prep.memoEntry.copyInto(mPage, 224, 2, 34)
            prep.memoEntry.copyInto(mPage, 2_784, 34, 106)
            for (k in 8_548 until 8_556) mPage[k] = 0xFF.toByte()
            val inspected = verifyBearerNoteFromAccountsFfi(encNote, bPage, mPage, null, false, pid)
            assertEquals(expectedDisp, inspected.paymentIdDisplay)
        }

        // 7. Mode 1 SelectiveDisclosureProof & Mode 3 ThresholdBalanceProof (real BLS12-381 Groth16!)
        val mVec = v.getJSONObject("modes_1_and_3")
        val m1Json = mVec.getString("mode1_receipt_json")
        val parsedM1 = parseSelectiveDisclosureProofJson(m1Json)
        assertEquals(0u, parsedM1.poolId)
        assertTrue(parsedM1.toString().contains("<REDACTED>"))
        val sd = parsedM1.proof
        assertTrue(wsolMintBytes.contentEquals(sd.mint))
        assertEquals(m1Json, exportSelectiveDisclosureProofJson(sd, parsedM1.poolId))
        // Strict canonical JSON rejection: slotInBundle=256 and non-integer protocolVersion=2.0 must fail
        val badSlot = m1Json.replace("\"slotInBundle\": 0", "\"slotInBundle\": 256")
        assertTrue(badSlot != m1Json)
        assertFailsWith<AudrenFfiException> { parseSelectiveDisclosureProofJson(badSlot) }
        val badVer = m1Json.replace("\"protocolVersion\": 2", "\"protocolVersion\": 2.0")
        assertTrue(badVer != m1Json)
        assertFailsWith<AudrenFfiException> { parseSelectiveDisclosureProofJson(badVer) }
        assertTrue(verifySelectiveDisclosureFieldConsistency(sd))
        val leaf0 = hexToBytes(v.getJSONObject("forest").getJSONArray("inserted_leaves_hex").getString(0))
        assertTrue(verifySelectiveDisclosureProof(sd, leaf0, null))
        assertTrue(sd.toString().contains("<REDACTED>"))

        val m3Ch = deriveGatewayHoldingsChallengeFfi(mVec.getString("mode3_verifier_domain"), wsolMintB58, 0uL)
        assertEquals(mVec.getString("mode3_challenge_hex"), bytesToHex(m3Ch))

        val m3Ctx = computeBalanceProofCtxHashFfi(
            pid,
            0u,
            0u,
            wsolMintB58,
            10_000_000uL,
            10_000_000uL,
            0u,
            1u,
            mVec.getString("mode3_verifier_domain"),
            m3Ch,
            1_900_000_000uL
        )
        assertEquals(mVec.getString("mode3_ctx_hash_hex"), bytesToHex(m3Ctx))

        val m3Json = decodeBalanceProofHeaderFfi(mVec.getString("mode3_header"))
        val m3Exp = FfiBalanceProofExpectation(
            programId = pid,
            poolId = 0u,
            expectedVkId = 0u,
            mint = wsolMintB58,
            minThreshold = 10_000_000uL,
            verifierDomain = mVec.getString("mode3_verifier_domain"),
            challenge = m3Ch,
            nowUnixOverride = 1_800_000_000uL,
            checkExpiry = true,
            requireExpiry = true,
            allowRetiredVkCheckpoints = false,
            maxSubProofs = 8u
        )
        val gVec = v.getJSONObject("groth16_abi")
        val m3Summary = verifyThresholdBalanceProofCryptoFfi(m3Json, m3Exp)
        assertEquals(10_000_000uL, m3Summary.provenThreshold)
        assertEquals(1u, m3Summary.subProofCount)
        assertEquals(gVec.getString("nf0_hex"), m3Summary.uniqueNullifiers[0])
        val m3Rpc = balanceProofRpcAccountsFfi(m3Json, m3Exp)
        assertEquals(p.getJSONObject("roots").getString("address"), m3Rpc.rootsPda)
        assertEquals(1, m3Rpc.nullifierPdas.size)

        // 8. Native BLS12-381 Groth16 Proving against Frozen Ceremony Keys (`4,457 B` -> `480 B`)
        val witnessBytes = hexToBytes(gVec.getString("witness_hex"))
        assertEquals(gVec.getInt("witness_bytes_len"), witnessBytes.size)
        val proved = proveJoinsplitWitnessBytes(witnessBytes, hexToBytes(gVec.getString("prove_seed_hex")))
        assertEquals(gVec.getInt("prove_output_len"), proved.size)
        assertEquals(gVec.getString("proof_192_hex"), bytesToHex(proved.copyOfRange(0, 192)))
        assertEquals(gVec.getString("nf0_hex"), bytesToHex(proved.copyOfRange(192, 224)))
        assertEquals(gVec.getString("nf1_hex"), bytesToHex(proved.copyOfRange(224, 256)))
        assertEquals(gVec.getString("cm0_hex"), bytesToHex(proved.copyOfRange(256, 288)))
        assertEquals(gVec.getString("cm1_hex"), bytesToHex(proved.copyOfRange(288, 320)))
        assertEquals(gVec.getString("cm2_hex"), bytesToHex(proved.copyOfRange(320, 352)))
        assertEquals(gVec.getString("b_inner_hex"), bytesToHex(proved.copyOfRange(352, 384)))

        // 9. CompactWalletStore & fail-closed untrusted cache
        val storeJson = compactStoreNewJson(0u, 12345uL)
        val summary = compactStoreSummaryFfi(storeJson)
        assertEquals(0u, summary.poolId)
        assertEquals(12345uL, summary.birthdaySlot)
        val restoredJson = compactStoreFromUntrustedCacheJson(storeJson, 0u, 999uL)
        assertEquals(999uL, compactStoreSummaryFfi(restoredJson).birthdaySlot)
        assertFailsWith<AudrenFfiException> {
            compactStoreFromUntrustedCacheJson(storeJson, 7u, 999uL)
        }
    }
}
