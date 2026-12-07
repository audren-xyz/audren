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
    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    private fun jsonByteArray(arr: JSONArray): ByteArray =
        ByteArray(arr.length()) { i -> arr.getInt(i).toByte() }

    @Test
    fun conformanceVectorsMatchSpec() {
        val specFile = File("../../spec/test-vectors.json").canonicalFile
        val v = JSONObject(specFile.readText())

        assertEquals(v.getInt("protocol_version").toUByte(), protocolVersion())
        val pid = v.getString("program_id")
        assertEquals(pid, canonicalProgramId())

        // 1. Keys, Subaccounts, FVK, BIP-350 Bech32m aud1 address, DeFi sessions
        val aliceVec = v.getJSONObject("alice")
        val aliceSeed = hexToBytes(aliceVec.getString("seed_hex"))
        val alice = deriveKeysFromSeed(aliceSeed)
        assertEquals(aliceVec.getString("spend_sk_hex"), bytesToHex(alice.spendSk))
        assertEquals(aliceVec.getString("spend_pk_hex"), bytesToHex(alice.spendPk))
        assertEquals(aliceVec.getString("nk_hex"), bytesToHex(alice.nk))
        assertEquals(aliceVec.getString("view_sk_hex"), bytesToHex(alice.viewSk))
        assertEquals(aliceVec.getString("view_pk_hex"), bytesToHex(alice.viewPk))
        assertEquals(aliceVec.getString("address"), alice.address)

        val decoded = decodeAudrenAddress(alice.address)
        assertEquals(aliceVec.getString("spend_pk_hex"), bytesToHex(decoded[0]))
        assertEquals(aliceVec.getString("view_pk_hex"), bytesToHex(decoded[1]))

        val sub1 = deriveSubaccountKeys(aliceSeed, 1u)
        assertEquals(v.getJSONObject("alice_sub1").getString("address"), sub1.address)

        val fvk = exportFullViewingKey(aliceSeed)
        assertEquals(aliceVec.getString("nk_hex"), bytesToHex(fvk.nk))

        val s0 = deriveDefiSessionKeypair(aliceSeed, 0u)
        assertEquals(v.getJSONObject("defi_session_0").getString("pubkey_b58"), s0.pubkeyB58)
        val s3 = deriveDefiSessionKeypair(aliceSeed, 3u)
        assertEquals(v.getJSONObject("defi_session_3").getString("pubkey_b58"), s3.pubkeyB58)

        // 2. Asset ID & 14 Canonical v1 PDAs
        val memoVec = v.getJSONObject("memo")
        val wsolMint = hexToBytes(memoVec.getString("mint_hex"))
        assertEquals(
            v.getJSONObject("asset_ids").getString("wsol_asset_id_hex"),
            bytesToHex(deriveAssetIdBytes(wsolMint))
        )
        val p = v.getJSONObject("pdas")
        val poolId = p.getLong("pool_id").toUInt()
        val laneId = p.getInt("lane_id").toUByte()
        val pageSeq = p.getLong("page_seq").toULong()
        val shardId = p.getInt("shard_id").toUByte()
        val nf = hexToBytes(p.getString("nullifier_hex"))

        assertEquals(p.getJSONObject("pool").getString("address"), derivePoolPda(pid, poolId).address)
        assertEquals(p.getJSONObject("vault_auth").getString("address"), deriveVaultAuthPda(pid, poolId).address)
        assertEquals(p.getJSONObject("lane").getString("address"), deriveLanePda(pid, poolId, laneId).address)
        assertEquals(p.getJSONObject("lane_rent").getString("address"), deriveLaneRentPda(pid, poolId, laneId).address)
        assertEquals(p.getJSONObject("subtree").getString("address"), deriveSubtreePda(pid, poolId, laneId, pageSeq).address)
        assertEquals(p.getJSONObject("subroot").getString("address"), deriveSubrootPda(pid, poolId, laneId, pageSeq).address)
        assertEquals(p.getJSONObject("memo").getString("address"), deriveMemoPda(pid, poolId, laneId, pageSeq).address)
        assertEquals(p.getJSONObject("nf_page").getString("address"), deriveNfPagePda(pid, poolId, laneId, pageSeq).address)
        val rootsPda = deriveRootsPda(pid, poolId)
        assertEquals(p.getJSONObject("roots").getString("address"), rootsPda.address)
        assertEquals(p.getJSONObject("roots").getInt("bump").toUByte(), rootsPda.bump)
        assertEquals(p.getJSONObject("nullifier").getString("address"), deriveNullifierPda(pid, poolId, nf).address)
        assertEquals(p.getJSONObject("escrow").getString("address"), deriveEscrowPda(pid, poolId, shardId).address)
        assertEquals(p.getJSONObject("unwrap").getString("address"), deriveUnwrapPda(pid, poolId, nf).address)
        assertEquals(p.getJSONObject("guardian").getString("address"), deriveGuardianPda(pid, poolId).address)
        assertEquals(
            p.getJSONObject("vault_guard_wsol").getString("address"),
            deriveVaultGuardPda(pid, poolId, "So11111111111111111111111111111111111111112").address
        )

        // 3. Versioned 106 B Memo Crypto + FVK Verify + Low-Order X25519 + Selective Disclosure
        val paymentId = hexToBytes(memoVec.getString("payment_id_hex"))
        val enc = encryptNoteMemo(
            alice.spendPk,
            alice.viewPk,
            hexToBytes(memoVec.getString("eph_secret_hex")),
            memoVec.getLong("amount").toULong(),
            wsolMint,
            paymentId
        )
        assertEquals(memoVec.getString("memo_106_hex"), bytesToHex(enc.memo106))
        assertEquals(memoVec.getString("commitment_hex"), bytesToHex(enc.commitment))

        val dec = decryptAndVerifyMemoEntry(fvk, enc.memo106, enc.commitment)
        assertNotNull(dec)
        assertEquals(memoVec.getLong("amount").toULong(), dec.amount)
        assertEquals(memoVec.getString("payment_id_hex"), bytesToHex(dec.paymentId))

        val lowVec = v.getJSONObject("low_order_x25519")
        assertFalse(checkMemoViewTag(fvk, ByteArray(2), hexToBytes(lowVec.getString("all_zero_epk_hex"))))
        assertFalse(checkMemoViewTag(fvk, ByteArray(2), hexToBytes(lowVec.getString("order_8_epk_hex"))))

        val bobVpk = hexToBytes(v.getJSONObject("bob").getString("view_pk_hex"))
        val dynM = prepareDynamicNoteMemo(bobVpk, hexToBytes(memoVec.getString("dyn_eph_secret_hex")))
        assertEquals(memoVec.getString("dyn_head_34_hex"), bytesToHex(dynM.dynHead34))
        assertEquals(memoVec.getString("dyn_mask_72_hex"), bytesToHex(dynM.dynMask72))

        // Track 2: PQ symmetric self-memos & nk-rooted decoy key
        val smVec = v.getJSONObject("self_memo")
        assertEquals(smVec.getString("self_memo_key_hex"), bytesToHex(deriveSelfMemoKey(alice.nk)))
        assertEquals(smVec.getString("decoy_key_hex"), bytesToHex(deriveDecoyKey(alice.nk)))
        val selfEnc = encryptSelfNoteMemo(
            alice.spendPk,
            alice.nk,
            hexToBytes(smVec.getString("ephemeral_seed_hex")),
            smVec.getLong("amount").toULong(),
            hexToBytes(smVec.getString("mint_hex")),
            hexToBytes(smVec.getString("payment_id_hex"))
        )
        assertEquals(smVec.getString("memo_106_hex"), bytesToHex(selfEnc.memo106))
        assertEquals(smVec.getString("commitment_hex"), bytesToHex(selfEnc.commitment))
        val selfDec = decryptAndVerifyMemoEntry(fvk, selfEnc.memo106, selfEnc.commitment)
        assertNotNull(selfDec)
        assertEquals(smVec.getLong("amount").toULong(), selfDec.amount)
        val selfDyn = prepareDynamicSelfNoteMemo(
            alice.nk,
            hexToBytes(smVec.getString("dyn_ephemeral_seed_hex"))
        )
        assertEquals(smVec.getString("dyn_head_34_hex"), bytesToHex(selfDyn.dynHead34))
        assertEquals(smVec.getString("dyn_mask_72_hex"), bytesToHex(selfDyn.dynMask72))
        val selfDynDec = decryptAndVerifyMemoEntry(
            fvk,
            hexToBytes(smVec.getString("dyn_stamped_memo_106_hex")),
            hexToBytes(smVec.getString("dyn_commitment_hex"))
        )
        assertNotNull(selfDynDec)
        assertTrue(selfDynDec.isDynamic)
        assertEquals(smVec.getLong("dyn_amount").toULong(), selfDynDec.amount)

        // Round-3 Audit regression: non-canonical bit-255 epk rejection + fail-closed invalid FVK
        val badEpkSelfMemo = hexToBytes(smVec.getString("memo_106_hex")).copyOf()
        badEpkSelfMemo[33] = (badEpkSelfMemo[33].toInt() or 0x80).toByte()
        assertEquals(
            null,
            decryptAndVerifyMemoEntry(
                fvk,
                badEpkSelfMemo,
                hexToBytes(smVec.getString("commitment_hex"))
            )
        )
        assertFalse(
            checkMemoViewTag(
                fvk,
                badEpkSelfMemo.copyOfRange(0, 2),
                badEpkSelfMemo.copyOfRange(2, 34)
            )
        )
        val zeroNkFvk = FfiFullViewingKey(fvk.spendPk, ByteArray(32), fvk.viewSk, fvk.viewPk)
        assertFailsWith<AudrenFfiException> {
            checkMemoViewTag(
                zeroNkFvk,
                selfEnc.memo106.copyOfRange(0, 2),
                selfEnc.memo106.copyOfRange(2, 34)
            )
        }
        assertFailsWith<AudrenFfiException> {
            decryptAndVerifyMemoEntry(zeroNkFvk, selfEnc.memo106, selfEnc.commitment)
        }
        val badPkFvk = FfiFullViewingKey(
            hexToBytes("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"),
            fvk.nk,
            fvk.viewSk,
            fvk.viewPk
        )
        assertFailsWith<AudrenFfiException> {
            decryptAndVerifyMemoEntry(badPkFvk, selfEnc.memo106, selfEnc.commitment)
        }

        val sdVec = v.getJSONObject("selective_disclosure")
        val sd = FfiSelectiveDisclosureProof(
            poolId = sdVec.getLong("pool_id").toUInt(),
            laneId = sdVec.getInt("lane_id").toUByte(),
            leafIndex = sdVec.getLong("leaf_index").toULong(),
            stealthOwner = jsonByteArray(sdVec.getJSONArray("stealth_owner")),
            mint = jsonByteArray(sdVec.getJSONArray("mint")),
            amount = sdVec.getLong("amount").toULong(),
            blinding = jsonByteArray(sdVec.getJSONArray("blinding")),
            commitment = jsonByteArray(sdVec.getJSONArray("commitment"))
        )
        assertTrue(verifySelectiveDisclosureProof(sd, enc.commitment))

        // 4. Context Hash & Account Decoders
        val ctxPriv = computeTransactCtxHashFfi(
            FfiTransactCtxHashParams(
                programId = pid,
                poolId = 0u,
                vkId = 0u,
                outLaneId = 2u,
                outputMask = 7u,
                assetMode = 0u,
                unwrapWsol = false,
                recipient = null,
                relayerFeeRecipient = null,
                publicAssetId = ByteArray(32),
                publicAmountOut = 0uL,
                relayerFeeAmount = 0uL,
                memosBytes = enc.memo106
            )
        )
        assertEquals(
            v.getJSONObject("ctx_hashes").getString("transact_private_ctx_hash_hex"),
            bytesToHex(ctxPriv)
        )

        val psVec = v.getJSONObject("pool_state")
        val ps = decodePoolStateAccount(hexToBytes(psVec.getString("raw_hex")))
        assertEquals(psVec.getInt("active_lanes").toUByte(), ps.activeLanes)
        assertEquals(psVec.getInt("paused").toUByte(), ps.paused)
        assertEquals(psVec.getLong("root_epoch_interval").toULong(), ps.rootEpochInterval)
        assertEquals(psVec.getString("pending_authority_b58"), ps.pendingAuthorityB58)
        assertEquals(psVec.getLong("authority_epoch").toUInt(), ps.authorityEpoch)

        // Track 1: PoolGuardian, VaultGuard, SetPaused, UpdatePool, TripSoundnessCanary, & Redaction
        val brVec = v.getJSONObject("blast_radius")
        val gd = decodePoolGuardianAccount(hexToBytes(brVec.getString("guardian_raw_hex")))
        assertEquals(brVec.getString("guardian_b58"), gd.guardianB58)
        assertEquals(brVec.getLong("guardian_authority_epoch").toUInt(), gd.authorityEpoch)
        val vg = decodeVaultGuardAccount(hexToBytes(brVec.getString("vault_guard_raw_hex")))
        assertEquals(brVec.getLong("vault_guard_max_outflow").toULong(), vg.maxOutflow)
        assertEquals(brVec.getLong("vault_guard_max_single_tx").toULong(), vg.maxSingleTx)
        assertEquals(
            brVec.getLong("vault_guard_expected_decayed_used").toULong(),
            decayedVaultGuardUsed(vg, brVec.getLong("vault_guard_eval_slot").toULong())
        )
        val vgEval = evaluateVaultGuardOutflow(
            vg,
            brVec.getLong("vault_guard_eval_amount").toULong(),
            brVec.getLong("vault_guard_eval_slot").toULong()
        )
        assertTrue(vgEval.allowed)
        assertEquals(brVec.getLong("vault_guard_expected_new_used").toULong(), vgEval.newUsedOutflow)
        assertEquals(brVec.getLong("vault_guard_expected_new_slot").toULong(), vgEval.newLastSlot)
        assertFalse(
            evaluateVaultGuardOutflow(
                vg,
                vg.maxSingleTx + 1uL,
                brVec.getLong("vault_guard_eval_slot").toULong()
            ).allowed
        )
        assertFalse(
            evaluateVaultGuardOutflow(
                vg.copy(usedOutflow = vg.maxOutflow - vg.maxSingleTx + 1uL),
                vg.maxSingleTx,
                vg.lastSlot
            ).allowed
        )
        val vgLag = vg.copy(enabled = true, usedOutflow = 0uL, lastSlot = 500uL, maxSingleTx = 0uL)
        val vgLagRes = evaluateVaultGuardOutflow(vgLag, 10uL, 490uL)
        assertTrue(vgLagRes.allowed)
        assertEquals(10uL, vgLagRes.newUsedOutflow)
        assertEquals(500uL, vgLagRes.newLastSlot)
        assertTrue(evaluateVaultGuardOutflow(vg.copy(enabled = false), ULong.MAX_VALUE, vg.lastSlot).allowed)
        assertFalse(
            evaluateVaultGuardOutflow(
                vg.copy(windowSlots = 3_024_001uL),
                1uL,
                vg.lastSlot + 1000uL
            ).allowed
        )
        val setGdIx = buildUpdatePoolIx(
            pid,
            s0.pubkeyB58,
            0u,
            FfiUpdatePoolAction.SetGuardian(s3.pubkeyB58)
        )
        assertEquals(38, setGdIx.data.size)
        assertEquals(4.toByte(), setGdIx.data[5])
        assertEquals(4, setGdIx.accounts.size)
        assertEquals(deriveGuardianPda(pid, 0u).address, setGdIx.accounts[2].pubkeyB58)
        assertEquals(
            brVec.getString("soundness_canary_public_input_hex"),
            bytesToHex(computeSoundnessCanaryPublicInput(pid, 0u, 0u))
        )
        assertEquals(165_000u, recommendedCuLimitTripSoundnessCanary())
        val spIx = buildSetPausedIx(pid, s3.pubkeyB58, 0u, 2u, true)
        assertEquals(3, spIx.accounts.size)
        assertTrue(spIx.data.contentEquals(byteArrayOf(7, 0, 0, 0, 0, 2)))
        val wsolMintB58Init = "So11111111111111111111111111111111111111112"
        val updVgIx = buildUpdatePoolIx(
            pid,
            s0.pubkeyB58,
            0u,
            FfiUpdatePoolAction.SetVaultGuard(
                mint = wsolMintB58Init,
                maxOutflow = 10_000_000_000uL,
                windowSlots = 150uL,
                maxSingleTx = 6_000_000_000uL,
                enabled = true,
                resetUsed = false
            )
        )
        assertEquals(5, updVgIx.accounts.size)
        assertEquals(deriveVaultGuardPda(pid, 0u, wsolMintB58Init).address, updVgIx.accounts[2].pubkeyB58)
        assertEquals(wsolMintB58Init, updVgIx.accounts[3].pubkeyB58)
        val canaryIx = buildTripSoundnessCanaryIx(pid, 0u, 0u, ByteArray(192))
        assertEquals(198, canaryIx.data.size)
        assertFailsWith<AudrenFfiException> { deriveSelfMemoKey(ByteArray(32)) }
        assertFailsWith<AudrenFfiException> { deriveDecoyKey(ByteArray(32)) }
        assertTrue(enc.toString().contains("<REDACTED>"))
        assertTrue(dynM.toString().contains("<REDACTED>"))
        assertTrue(dec.toString().contains("<REDACTED>"))
        assertTrue(selfEnc.toString().contains("<REDACTED>"))
        assertTrue(selfDyn.toString().contains("<REDACTED>"))
        assertTrue(selfDec.toString().contains("<REDACTED>"))

        val rhVec = v.getJSONObject("root_history")
        val rhRaw = hexToBytes(rhVec.getString("raw_hex"))
        assertEquals(rhVec.getInt("account_len"), rhRaw.size)
        val rh = decodeGlobalRootHistoryAccount(rhRaw)
        assertEquals(rhVec.getLong("pool_id").toUInt(), rh.poolId)
        assertEquals(rhVec.getInt("bump").toUByte(), rh.bump)
        assertEquals(rhVec.getInt("slot_cursor").toUShort(), rh.slotCursor)
        assertEquals(rhVec.getInt("epoch_cursor").toUShort(), rh.epochCursor)
        assertEquals(rhVec.getInt("slot_count").toUShort(), rh.slotCount)
        assertEquals(rhVec.getInt("epoch_count").toUShort(), rh.epochCount)
        assertEquals(rhVec.getLong("latest_slot").toULong(), rh.latestSlot)
        assertEquals(rhVec.getLong("stable_epoch_id").toULong(), rh.stableEpochId)
        assertEquals(rhVec.getLong("stable_slot").toULong(), rh.stableSlot)
        assertEquals(rhVec.getLong("epoch_interval").toULong(), rh.epochInterval)
        assertEquals(rhVec.getString("latest_super_root_hex"), bytesToHex(rh.latestSuperRoot))
        assertEquals(rhVec.getString("stable_super_root_hex"), bytesToHex(rh.stableSuperRoot))
        assertEquals(rhVec.getLong("lane2_leaf_count").toULong(), rh.latestLaneCounts[2])
        assertEquals(rhVec.getLong("lane2_leaf_count").toULong(), rh.stableLaneCounts[2])
        assertEquals("https://gateway.audren.xyz", defaultRelayUrl())
        assertTrue(jupiterCpiExcludedDexes().isNotEmpty())

        // 5. Native BN254 Groth16 proving via `proveJoinsplitWitnessBytes`
        val zeroHashes = listOf(
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0532fd436e19c70e51209694d9c215250937921b8b79060488c1206db73e9946",
            "1ea8dbbca1ca3a574b1b871aad1e8bc47571c7e11a99a6fb25f3f19d4bfad32c",
            "1b98ec5a992cd3688e655aef8674386f4e84f0a442eaab4840427e359c214dd2",
            "0fd83a3939005974d559c13c652a31942ffd61cab9a038e04239af96cafaee14",
            "11eb54967ae25ce42205223461cda9dbb1a1811db38b71e404d1fd94c9627777",
            "1c682a99981cf10a215d2788721e0ca060ddc0932cbb04c903eee3bd899dcfc0",
            "2b3de1ae8e72d64a5cb03934061e3fd03789273f370e32d576ae54b4cbeca719",
            "1b64ed0dc55f80f1f3da256b451baf16110fc268311a13fe903f87945b734861",
            "06efb4c4a55b0225fd1088d357b2432f422b0593015c57980e373ecef9029c72",
            "262138dff44f5352d2d7ec48461c771444a6c00c761a3263735d0a99143a51f1",
            "07ea118d86ace14a8eaa26fc18b36fefe7d5f5b00e0eb9ebfd1c88f37131c178",
            "0c2a4af81a2cd78159ce2f3d7ee05367fc5b3c3e1becea2a86d1e66dd27ffb7f",
            "1a953a710c22f79c369c976fc9981ffdbfe236695297fec65886e645e6fa2884",
            "16b0c5e286286eb6c4774ad6292b4f0bdc5b36cb7890b27544268892ae255e0d",
            "2dd7186449cc82702fb8f2d7fa86e0095263f8afb521e1976f499e67a0d7cbb8",
            "151399c724e17408a7a43cdadba2fc000da9339c56e4d49c6cdee6c4356fbc68",
            "1905d56dc6be6157b64b80d21a207b96e862aea4b68f4674ce4c1b7db4a8bc2e",
            "16d33ae1e54afb1453fc544206899ddf3e1a5bdc7f6d8993550aa6876a380319",
            "16e195c570f224cc86219527096fa55516cc9ee1b96764dd263db0884983fdaf"
        )
        fun u64Le(x: Long): ByteArray = ByteArray(8) { i -> ((x ushr (i * 8)) and 0xff).toByte() }
        fun u64Be32(x: Long): ByteArray = ByteArray(32).also { b ->
            for (i in 0 until 8) b[24 + i] = ((x ushr ((7 - i) * 8)) and 0xff).toByte()
        }
        val g16 = v.getJSONObject("groth16")
        val wsolAsset = hexToBytes(v.getJSONObject("asset_ids").getString("wsol_asset_id_hex"))
        val w = java.io.ByteArrayOutputStream(4611)
        w.write(hexToBytes(g16.getString("super_root_hex")))
        w.write(wsolAsset)
        w.write(ByteArray(32))
        w.write(u64Le(0L))
        w.write(u64Le(0L))
        w.write(ctxPriv)
        w.write(1) // omit_nf1 = true

        // Input 0: real note at lane 2, leaf 5
        w.write(alice.spendSk)
        w.write(enc.tweak)
        w.write(wsolAsset)
        w.write(u64Le(memoVec.getLong("amount")))
        w.write(enc.blinding)
        w.write(0) // is_dummy = false
        val pos = ByteArray(20)
        pos[0] = 1
        pos[1] = 1
        pos[18] = 2
        w.write(pos)
        for (zh in zeroHashes) {
            val z = hexToBytes(zh)
            repeat(3) { w.write(z) }
        }

        // Input 1: dummy
        w.write(alice.spendSk)
        w.write(ByteArray(32))
        w.write(wsolAsset)
        w.write(u64Le(0L))
        w.write(u64Be32(0x5555L))
        w.write(1) // is_dummy = true
        w.write(ByteArray(20 + 20 * 3 * 32))

        // Outputs 0, 1, 2
        w.write(hexToBytes(g16.getString("out0_stealth_owner_hex")))
        w.write(wsolAsset)
        w.write(u64Le(1_000_000L))
        w.write(u64Be32(0x201L))

        w.write(hexToBytes(g16.getString("out1_stealth_owner_hex")))
        w.write(wsolAsset)
        w.write(u64Le(500_000L))
        w.write(u64Be32(0x202L))

        w.write(ByteArray(32))
        w.write(wsolAsset)
        w.write(u64Le(0L))
        w.write(u64Be32(0x203L))

        val witnessBytes = w.toByteArray()
        assertEquals(4611, witnessBytes.size)

        val proved = proveJoinsplitWitnessBytes(witnessBytes, ByteArray(32) { 0x99.toByte() })
        assertEquals(g16.getString("nf0_hex"), bytesToHex(proved.nf0))
        assertEquals(g16.getString("nf1_hex"), bytesToHex(proved.nf1))
        assertEquals(g16.getString("cm0_hex"), bytesToHex(proved.cm0))
        assertEquals(g16.getString("cm1_hex"), bytesToHex(proved.cm1))
        assertEquals(g16.getString("cm2_hex"), bytesToHex(proved.cm2))
        assertEquals(g16.getString("public_input_hash_hex"), bytesToHex(proved.publicInputHash))
        assertEquals(g16.getString("proof_192_hex"), bytesToHex(proved.proof192))

        // 6. UniFFI zero-panic, secret-redacted toString(), extraWritablePubkeys & strict address/bounds checks
        val sentinelKeysStr = alice.toString()
        val sentinelFvkStr = fvk.toString()
        val sentinelSessionStr = s0.toString()
        assertTrue(sentinelKeysStr.contains("<REDACTED>"))
        assertTrue(sentinelFvkStr.contains("<REDACTED>"))
        assertTrue(sentinelSessionStr.contains("<REDACTED>"))
        assertFalse(sentinelKeysStr.contains(alice.spendSk.contentToString()))
        assertFalse(sentinelKeysStr.contains(alice.viewSk.contentToString()))
        assertFalse(sentinelFvkStr.contains(fvk.viewSk.contentToString()))
        assertFalse(sentinelFvkStr.contains(fvk.nk.contentToString()))
        assertFalse(sentinelSessionStr.contains(s0.secretSeed.contentToString()))
        assertFailsWith<AudrenFfiException> { decodeAudrenAddress(" " + alice.address) }
        assertFailsWith<AudrenFfiException> { buildOpenPageIx(pid, s0.pubkeyB58, 4u, 0u, 0u, 0uL) }
        assertFailsWith<AudrenFfiException> { deriveLanePda(pid, 0u, 16u) }
        assertFailsWith<AudrenFfiException> { buildInitRootHistoryIx(pid, s0.pubkeyB58, 0u, 0uL, 4u) }
        val initRhIx = buildInitRootHistoryIx(pid, s0.pubkeyB58, 0u, 32uL, 4u)
        assertEquals(rhVec.getInt("tag_init_root_history").toByte(), initRhIx.data[0])
        assertEquals(8, initRhIx.accounts.size)
        assertFailsWith<AudrenFfiException> {
            buildTransactIx(
                FfiTransactParams(
                    programId = pid,
                    payer = s0.pubkeyB58,
                    poolId = 0u,
                    vkId = 0u,
                    rootRingKind = 0u,
                    rootRingIdx = 0u,
                    outLaneId = 2u,
                    outSubSeq = 0uL,
                    outRootSeq = 0uL,
                    outMemoSeq = 0uL,
                    outNfSeq = 0uL,
                    nextSubSeq = null,
                    nextMemoSeq = null,
                    nextNfSeq = null,
                    outputMask = 0u,
                    assetMode = 1u,
                    unwrapWsol = false,
                    publicMint = null,
                    publicVaultAta = null,
                    publicTokenProg = null,
                    proof192 = proved.proof192,
                    nf0 = proved.nf0,
                    nf1 = proved.nf1,
                    cm0 = proved.cm0,
                    cm1 = proved.cm1,
                    cm2 = proved.cm2,
                    publicAmountOut = 1uL,
                    relayerFeeAmount = 0uL,
                    recipient = s0.pubkeyB58,
                    relayerFeeRecipient = s0.pubkeyB58,
                    memosBytes = ByteArray(0),
                    transferHookAccounts = emptyList()
                )
            )
        }
        assertFalse(verifySelectiveDisclosureProof(sd.copy(laneId = 16u), enc.commitment))

        val hPromoted = computeExecCtxHashFfi(
            FfiExecCtxHashParams(
                programId = pid,
                poolId = 0u,
                vkId = 0u,
                outLaneId = 1u,
                escrowShard = 3u,
                changeMask = 0u,
                feeOnOutput = false,
                assetIn = ByteArray(32) { 1 },
                amountIn = 100uL,
                relayerFeeAmount = 0uL,
                relayerFeeRecipient = null,
                assetOut = ByteArray(32) { 2 },
                minAmountOut = 50uL,
                routerProg = s0.pubkeyB58,
                routerAccounts = listOf(FfiAccountMeta(s3.pubkeyB58, false, false)),
                extraWritablePubkeys = listOf(s3.pubkeyB58),
                outStealthOwner = ByteArray(32) { 3 },
                outBlinding = ByteArray(32) { 4 },
                dynMemoHead = ByteArray(34) { 5 },
                dynMask72 = ByteArray(72) { 6 },
                routerIxData = byteArrayOf(1, 2),
                changeMemos = ByteArray(0)
            )
        )
        val hExplicit = computeExecCtxHashFfi(
            FfiExecCtxHashParams(
                programId = pid,
                poolId = 0u,
                vkId = 0u,
                outLaneId = 1u,
                escrowShard = 3u,
                changeMask = 0u,
                feeOnOutput = false,
                assetIn = ByteArray(32) { 1 },
                amountIn = 100uL,
                relayerFeeAmount = 0uL,
                relayerFeeRecipient = null,
                assetOut = ByteArray(32) { 2 },
                minAmountOut = 50uL,
                routerProg = s0.pubkeyB58,
                routerAccounts = listOf(FfiAccountMeta(s3.pubkeyB58, false, true)),
                extraWritablePubkeys = emptyList(),
                outStealthOwner = ByteArray(32) { 3 },
                outBlinding = ByteArray(32) { 4 },
                dynMemoHead = ByteArray(34) { 5 },
                dynMask72 = ByteArray(72) { 6 },
                routerIxData = byteArrayOf(1, 2),
                changeMemos = ByteArray(0)
            )
        )
        assertEquals(bytesToHex(hExplicit), bytesToHex(hPromoted))

        // 7. v1.3.0 Auto-OpenPage custom programId, Token-2022 ATA CU limits, and zero-rent parity
        val plannedDefault = planAutoOpenPages(
            programId = pid,
            poolId = 0u,
            laneId = 0u,
            nextLeaf = 86uL,
            nfCount = 540uL,
            numOutputs = 1u,
            numNfs = 1u,
            existingPages = emptyList()
        )
        assertEquals(2, plannedDefault.size)
        assertEquals(2u.toUByte(), plannedDefault[0].pageKind)
        assertEquals(deriveMemoPda(pid, 0u, 0u, 1uL).address, plannedDefault[0].pdaB58)
        assertEquals(3u.toUByte(), plannedDefault[1].pageKind)
        assertEquals(deriveNfPagePda(pid, 0u, 0u, 1uL).address, plannedDefault[1].pdaB58)

        val customPid = s0.pubkeyB58
        val plannedCustom = planAutoOpenPages(
            programId = customPid,
            poolId = 0u,
            laneId = 0u,
            nextLeaf = 86uL,
            nfCount = 540uL,
            numOutputs = 1u,
            numNfs = 1u,
            existingPages = emptyList()
        )
        assertEquals(2, plannedCustom.size)
        assertEquals(deriveMemoPda(customPid, 0u, 0u, 1uL).address, plannedCustom[0].pdaB58)
        assertTrue(plannedCustom[0].pdaB58 != plannedDefault[0].pdaB58)
        val filteredCustom = planAutoOpenPages(
            programId = customPid,
            poolId = 0u,
            laneId = 0u,
            nextLeaf = 86uL,
            nfCount = 540uL,
            numOutputs = 1u,
            numNfs = 1u,
            existingPages = listOf(plannedCustom[0])
        )
        assertEquals(1, filteredCustom.size)
        assertEquals(plannedCustom[1].pdaB58, filteredCustom[0].pdaB58)
        val filteredCustomCoord = planAutoOpenPages(
            programId = customPid,
            poolId = 0u,
            laneId = 0u,
            nextLeaf = 86uL,
            nfCount = 540uL,
            numOutputs = 1u,
            numNfs = 1u,
            existingPages = listOf(FfiOpenPageSpec(pageKind = 2u, pageSeq = 1uL, pdaB58 = ""))
        )
        assertEquals(1, filteredCustomCoord.size)
        assertEquals(plannedCustom[1].pdaB58, filteredCustomCoord[0].pdaB58)
        assertFailsWith<AudrenFfiException> {
            planAutoOpenPages("not-valid-pid!!!", 0u, 0u, 86uL, 0uL, 1u, 0u, emptyList())
        }

        assertEquals(87_500u, recommendedCuLimitOpenPage(2u, byteArrayOf(250.toByte())))
        assertEquals(
            (140_000 + 40_000 + 30_000 + 2 * 45_000 + 7_500).toUInt(),
            recommendedCuLimitDeposit(
                hasTransferHook = true,
                openPageCount = 1u,
                createAtaCount = 1u,
                createToken2022AtaCount = 2u,
                bumps = byteArrayOf(253.toByte(), 252.toByte())
            )
        )
        assertEquals(
            (295_000 + 40_000 + 30_000 + 2 * 45_000 + 1_500).toUInt(),
            recommendedCuLimitTransact(
                isPublicWithdraw = true,
                hasTransferHook = true,
                outputMask = 0b001u,
                openPageCount = 1u,
                createAtaCount = 1u,
                createToken2022AtaCount = 2u,
                bumps = byteArrayOf(254.toByte())
            )
        )
        assertEquals(
            (285_000 + 25_000 + 300_000 + 40_000 + 30_000 + 2 * 45_000 + 22_500).toUInt(),
            recommendedCuLimitExecViaEscrow(
                routerCuLimit = 300_000u,
                hasToken2022Leg = true,
                openPageCount = 1u,
                createAtaCount = 1u,
                createToken2022AtaCount = 2u,
                bumps = byteArrayOf(240.toByte(), 255.toByte())
            )
        )
        assertEquals(
            1_400_000u,
            recommendedCuLimitExecViaEscrow(
                routerCuLimit = 1_300_000u,
                hasToken2022Leg = true,
                openPageCount = 2u,
                createAtaCount = 1u,
                createToken2022AtaCount = 2u,
                bumps = byteArrayOf(0, 0)
            )
        )

        assertEquals(3uL, deterministicNoteRentFeeFfi(10_000_000uL, 0uL, 0uL, 0uL))
        assertEquals(2uL, deterministicNoteRentFeeFfi(2uL, 0uL, 0uL, 0uL))
        assertEquals(0uL, deterministicNoteRentFeeFfi(0uL, 0uL, 0uL, 0uL))

        // 8. v1.5.0 Protocol-neutral exports, ctx_hash vectors, wallet planners & Token-2022 helpers
        assertEquals("https://devnet-gateway.audren.xyz", defaultDevnetRelayUrl())
        val sub1Fvk = exportSubaccountFullViewingKey(aliceSeed, 1u)
        assertEquals(v.getJSONObject("alice_sub1").getString("nk_hex"), bytesToHex(sub1Fvk.nk))
        assertEquals(alice.address, encodeAudrenAddress(alice.spendPk, alice.viewPk))

        val p2 = poseidonHash(listOf(ByteArray(32), ByteArray(32)))
        assertEquals(32, p2.size)
        assertFailsWith<AudrenFfiException> { poseidonHash(listOf(ByteArray(32))) }

        val dynGeneric = prepareDynamicNoteMemo(bobVpk, hexToBytes(memoVec.getString("dyn_eph_secret_hex")))
        assertEquals(bytesToHex(dynM.dynHead34), bytesToHex(dynGeneric.dynHead34))
        assertEquals(bytesToHex(dynM.dynMask72), bytesToHex(dynGeneric.dynMask72))

        val ctxWsol = computeTransactCtxHashFfi(
            FfiTransactCtxHashParams(
                programId = pid,
                poolId = 0u,
                vkId = 0u,
                outLaneId = 2u,
                outputMask = 0u,
                assetMode = 1u,
                unwrapWsol = true,
                recipient = s0.pubkeyB58,
                relayerFeeRecipient = s3.pubkeyB58,
                publicAssetId = wsolAsset,
                publicAmountOut = 1_000_000_000uL,
                relayerFeeAmount = 5_000_000uL,
                memosBytes = ByteArray(0)
            )
        )
        assertEquals(
            v.getJSONObject("ctx_hashes").getString("transact_wsol_unwrap_ctx_hash_hex"),
            bytesToHex(ctxWsol)
        )

        val usdcAsset = hexToBytes(v.getJSONObject("asset_ids").getString("usdc_asset_id_hex"))
        val ctxExecV15 = computeExecCtxHashFfi(
            FfiExecCtxHashParams(
                programId = pid,
                poolId = 0u,
                vkId = 0u,
                outLaneId = 1u,
                escrowShard = 3u,
                changeMask = 1u,
                feeOnOutput = true,
                assetIn = usdcAsset,
                amountIn = 50_000_000uL,
                relayerFeeAmount = 2_000_000uL,
                relayerFeeRecipient = s3.pubkeyB58,
                assetOut = wsolAsset,
                minAmountOut = 400_000_000uL,
                routerProg = s0.pubkeyB58,
                routerAccounts = listOf(FfiAccountMeta(s3.pubkeyB58, false, true)),
                extraWritablePubkeys = emptyList(),
                outStealthOwner = enc.stealthOwner,
                outBlinding = enc.blinding,
                dynMemoHead = dynM.dynHead34,
                dynMask72 = dynM.dynMask72,
                routerIxData = byteArrayOf(1, 2, 3, 4),
                changeMemos = enc.memo106,
                refundLeftover = true,
                zeroOutput = false,
                nativeSolIn = false,
                nativeSolOut = true,
                separateHookAccounts = true,
                hookAccounts = listOf(FfiAccountMeta(s0.pubkeyB58, false, false))
            )
        )
        assertEquals(32, ctxExecV15.size)

        val snap = selectRootSnapshotForNotes(
            rhRaw,
            rhVec.getLong("pool_id").toUInt(),
            listOf(FfiNoteCoord(laneId = 2u, leafIndex = 0uL))
        )
        assertEquals(1u.toUByte(), snap.ringKind)

        val mintHex = memoVec.getString("mint_hex")
        val z32 = "00".repeat(32)
        val z14 = "00".repeat(14)
        val nfA = "01" + "00".repeat(31)
        val nfB = "02" + "00".repeat(31)
        val nfC = "03" + "00".repeat(31)
        val lane0Json = """{"finalized_subroots":[],"frontier_sub_seq":0,"frontier_leaves":["$nfA","$nfB","$nfC"],"next_memo_leaf":3,"next_nf_index":0}"""
        val emptyLaneJson = """{"finalized_subroots":[],"frontier_sub_seq":0,"frontier_leaves":[],"next_memo_leaf":0,"next_nf_index":0}"""
        val lanesJson = (listOf(lane0Json) + List(15) { emptyLaneJson }).joinToString(",")
        val storeJson = """
            {"pool_id":0,"birthday_slot":0,"lanes":[$lanesJson],"notes":[
              {"pool_id":0,"lane_id":0,"leaf_index":0,"global_leaf_index":0,"mint":"$mintHex","amount":300,"tweak":"$z32","blinding":"$z32","stealth_owner":"$z32","commitment":"$nfA","nullifier":"$nfA","payment_id":"$z14","is_dynamic":false,"spent":false},
              {"pool_id":0,"lane_id":0,"leaf_index":1,"global_leaf_index":1,"mint":"$mintHex","amount":200,"tweak":"$z32","blinding":"$z32","stealth_owner":"$z32","commitment":"$nfB","nullifier":"$nfB","payment_id":"$z14","is_dynamic":false,"spent":false},
              {"pool_id":0,"lane_id":0,"leaf_index":2,"global_leaf_index":2,"mint":"$mintHex","amount":100,"tweak":"$z32","blinding":"$z32","stealth_owner":"$z32","commitment":"$nfC","nullifier":"$nfC","payment_id":"$z14","is_dynamic":false,"spent":false}
            ]}
        """.trimIndent()
        val wsolMintB58 = "So11111111111111111111111111111111111111112"
        val sel = selectInputNotesFfi(storeJson, wsolMintB58, 500uL, FfiNoteSelectionStrategy.PRIVACY_CONSOLIDATE, null)
        assertEquals(2, sel?.size)
        val pairs = planConsolidationPairsFfi(storeJson, wsolMintB58, 4u, null)
        assertEquals(1, pairs.size)
        val plan = planMultiNoteSpendFfi(storeJson, wsolMintB58, 550uL, FfiNoteSelectionStrategy.PRIVACY_CONSOLIDATE, null, 4u, 10uL)
        assertTrue(plan is FfiSpendPlan.NeedsConsolidation)
        assertEquals(1, plan.mergePairs.size)
        assertEquals(1u, plan.roundsNeeded)
        assertEquals(600uL, plan.totalAvailable)

        assertEquals(null, parseToken2022TransferHookFfi(ByteArray(82)))
        assertFalse(inspectToken2022UnsafeSelfPayFfi(ByteArray(82)))
        assertEquals(1000uL, computeExecRouterInputAmountFfi(1000uL, null, 0uL))
        assertTrue(deriveExtraAccountMetaListPdaFfi(wsolMintB58, s0.pubkeyB58).address.isNotEmpty())

        val depIx = buildDepositIx(
            FfiDepositParams(
                programId = pid,
                depositor = s0.pubkeyB58,
                poolId = 0u,
                mint = wsolMintB58,
                sourceAccount = s0.pubkeyB58,
                vaultAta = s3.pubkeyB58,
                tokenProg = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
                laneId = 0u,
                subPageSeq = 0uL,
                rootPageSeq = 0uL,
                memoPageSeq = 0uL,
                nextSubSeq = null,
                nextMemoSeq = null,
                nativeSol = true,
                feeFromAmount = false,
                amount = 1_000_000uL,
                stealthOwner = enc.stealthOwner,
                blinding = enc.blinding,
                memo106 = enc.memo106,
                transferHookAccounts = emptyList()
            )
        )
        assertEquals(3.toByte(), depIx.data[0])

        val execIx = buildExecViaEscrowIx(
            FfiExecViaEscrowParams(
                programId = pid,
                payer = s0.pubkeyB58,
                poolId = 0u,
                vkId = 0u,
                rootRingKind = 1u,
                rootRingIdx = 0u,
                outLaneId = 0u,
                outSubSeq = 0uL,
                outRootSeq = 0uL,
                outMemoSeq = 0uL,
                outNfSeq = 0uL,
                nextSubSeq = null,
                nextMemoSeq = null,
                nextNfSeq = null,
                escrowShard = 0u,
                changeMask = 0u,
                feeOnOutput = false,
                inLeg = listOf(wsolMintB58, s3.pubkeyB58, s0.pubkeyB58, "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"),
                outLeg = listOf(wsolMintB58, s3.pubkeyB58, s0.pubkeyB58, "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"),
                relayerFeeAmount = 0uL,
                relayerFeeRecipient = null,
                proof192 = proved.proof192,
                nf0 = proved.nf0,
                nf1 = proved.nf1,
                cm0 = proved.cm0,
                cm1 = proved.cm1,
                cm2 = proved.cm2,
                amountIn = 1000uL,
                minAmountOut = 0uL,
                outStealthOwner = ByteArray(32),
                outBlinding = ByteArray(32),
                dynMemoHead = dynM.dynHead34,
                dynMask72 = dynM.dynMask72,
                routerProg = s0.pubkeyB58,
                routerIxData = byteArrayOf(1),
                routerAccounts = listOf(FfiAccountMeta(s3.pubkeyB58, false, true)),
                extraWritablePubkeys = emptyList(),
                changeMemos = ByteArray(0),
                refundLeftover = false,
                zeroOutput = true,
                nativeSolIn = false,
                nativeSolOut = false,
                separateHookAccounts = false,
                hookAccounts = emptyList()
            )
        )
        assertEquals(6.toByte(), execIx.data[0])
        assertFalse(execIx.accounts[2].isWritable)

        // Mode 3: Live ZK Proof of Holdings (`audren-balance-proof/v1`) conformance
        val bp = v.getJSONObject("balance_proof")
        val bpProofObj = bp.getJSONObject("proof")
        val bpProofJson = bpProofObj.toString()
        val bpChallenge = hexToBytes(bp.getString("challenge_hex"))
        val bpMinThreshold = bp.getLong("min_threshold").toULong()
        val bpExpires = bp.getLong("expires_at_unix").toULong()
        val bpDomain = bp.getString("verifier_domain")
        val bpMint = bpProofObj.getString("mint")

        val bpCtx = computeBalanceProofCtxHash(
            programId = pid,
            poolId = 0u,
            vkId = 0u,
            mint = bpMint,
            minThreshold = bpMinThreshold,
            subThreshold = bpMinThreshold,
            subIndex = 0u,
            subCount = 1u,
            verifierDomain = bpDomain,
            challenge = bpChallenge,
            expiresAtUnix = bpExpires
        )
        assertEquals(bp.getString("ctx_hash_hex"), bytesToHex(bpCtx))

        val bpExp = FfiBalanceProofExpectation(
            programId = pid,
            poolId = 0u,
            mint = bpMint,
            minThreshold = bpMinThreshold,
            verifierDomain = bpDomain,
            challenge = bpChallenge,
            nowUnix = 1_900_000_000uL,
            requireExpiry = true,
            maxSubProofs = 8u
        )
        val bpSummary = verifyThresholdBalanceProofCryptoFfi(bpProofJson, bpExp)
        assertEquals(bpMinThreshold, bpSummary.provenThreshold)
        assertEquals(1u, bpSummary.subProofCount)
        assertEquals(2, bpSummary.uniqueNullifiers.size)

        val bpRpc = balanceProofRpcAccountsFfi(bpProofJson)
        assertEquals(v.getJSONObject("pdas").getJSONObject("roots").getString("address"), bpRpc.rootsPda)
        assertEquals(2, bpRpc.nullifierPdas.size)

        val rhRawBytes = hexToBytes(v.getJSONObject("root_history").getString("raw_hex"))
        val rhLatestSlot = rhVec.getLong("latest_slot").toULong()
        val bpLive = verifyThresholdBalanceProofOnChainFfi(
            bpProofJson,
            bpExp,
            rhRawBytes,
            listOf(false, false),
            null
        )
        assertEquals(bpMinThreshold, bpLive.provenThreshold)

        // Convenience wrapper without verifiedAtSlot MUST fail closed when maxRootAgeSlots is set
        assertFailsWith<AudrenFfiException> {
            verifyThresholdBalanceProofOnChainFfi(
                bpProofJson,
                bpExp,
                rhRawBytes,
                listOf(false, false),
                0uL
            )
        }

        // Explicit verifiedAtSlot succeeds with maxRootAgeSlots; null or 0uL fails closed even with GlobalRootHistory
        val bpLiveAtSlot = verifyThresholdBalanceProofOnChainWithCheckpointsFfi(
            bpProofJson,
            bpExp,
            rhRawBytes,
            emptyList(),
            listOf(false, false),
            rhLatestSlot,
            0uL
        )
        assertEquals(bpMinThreshold, bpLiveAtSlot.summary.provenThreshold)
        assertFailsWith<AudrenFfiException> {
            verifyThresholdBalanceProofOnChainWithCheckpointsFfi(
                bpProofJson,
                bpExp,
                rhRawBytes,
                emptyList(),
                listOf(false, false),
                null,
                0uL
            )
        }
        assertFailsWith<AudrenFfiException> {
            verifyThresholdBalanceProofOnChainWithCheckpointsFfi(
                bpProofJson,
                bpExp,
                rhRawBytes,
                emptyList(),
                listOf(false, false),
                0uL,
                0uL
            )
        }

        assertFailsWith<AudrenFfiException> {
            verifyThresholdBalanceProofOnChainFfi(
                bpProofJson,
                bpExp,
                rhRawBytes,
                listOf(true, false),
                null
            )
        }

        val bpDecoded = decodeBalanceProofHeaderFfi(bp.getString("header_b64url"))
        assertEquals(bp.getString("header_b64url"), encodeBalanceProofHeaderFfi(bpDecoded))

        val bpG16 = v.getJSONObject("groth16")
        assertTrue(
            verifyGroth16Proof192Ffi(
                hexToBytes(bpG16.getString("proof_192_hex")),
                hexToBytes(bpG16.getString("public_input_hash_hex"))
            )
        )

        // Native 1-call Mode 3 proving from CompactWalletStore + stateless Gateway challenge
        val memo = v.getJSONObject("memo")
        val gwChal = deriveGatewayHoldingsChallengeFfi("gateway.audren.xyz", wsolMintB58, 42uL)
        assertEquals(32, gwChal.size)
        val lane2AliceJson =
            """{"finalized_subroots":[],"frontier_sub_seq":0,"frontier_leaves":["$z32","$z32","$z32","$z32","$z32","${memo.getString("commitment_hex")}"],"next_memo_leaf":6,"next_nf_index":0}"""
        val aliceLanesJson =
            (listOf(emptyLaneJson, emptyLaneJson, lane2AliceJson) + List(13) { emptyLaneJson }).joinToString(",")
        val globalLeaf25 = (2uL shl 36) or 5uL
        val aliceStoreJson = """
            {"pool_id":0,"birthday_slot":0,"lanes":[$aliceLanesJson],"notes":[
              {"pool_id":0,"lane_id":2,"leaf_index":5,"global_leaf_index":$globalLeaf25,"mint":"$mintHex","amount":${memo.getLong("amount")},"tweak":"${bytesToHex(enc.tweak)}","blinding":"${bytesToHex(enc.blinding)}","stealth_owner":"${bytesToHex(enc.stealthOwner)}","commitment":"${memo.getString("commitment_hex")}","nullifier":"${bpG16.getString("nf0_hex")}","payment_id":"${memo.getString("payment_id_hex")}","is_dynamic":false,"spent":false}
            ]}
        """.trimIndent()
        val nativeThreshold = (memo.getLong("amount") / 2L).toULong()
        val nativeParams = FfiProveHoldingsParams(
            spendSk = alice.spendSk,
            storeJson = aliceStoreJson,
            rootHistoryAccountData = rhRawBytes,
            mint = wsolMintB58,
            minThreshold = nativeThreshold,
            verifierDomain = "gateway.audren.xyz",
            challenge = gwChal,
            expiresAtUnix = 2_000_000_000uL
        )
        val paramsStr = nativeParams.toString()
        assertTrue(paramsStr.contains("spendSk=<REDACTED>"))
        assertTrue(paramsStr.contains("storeJson=<REDACTED>"))
        assertFalse(paramsStr.contains(memo.getString("commitment_hex")))
        val nativeProofJson = proveThresholdBalanceFromStoreFfi(nativeParams)
        val nativeExp = FfiBalanceProofExpectation(
            programId = pid,
            mint = wsolMintB58,
            minThreshold = nativeThreshold,
            verifierDomain = "gateway.audren.xyz",
            challenge = gwChal,
            nowUnix = 1_900_000_000uL,
            requireExpiry = true
        )
        val nativeVerified = verifyThresholdBalanceProofOnChainFfi(
            nativeProofJson,
            nativeExp,
            rhRawBytes,
            listOf(false, false),
            null
        )
        assertEquals(nativeThreshold, nativeVerified.provenThreshold)
        assertEquals(1u, nativeVerified.subProofCount)

        val nativeVerifiedAtSlot = verifyThresholdBalanceProofOnChainWithCheckpointsFfi(
            nativeProofJson,
            nativeExp,
            rhRawBytes,
            emptyList(),
            listOf(false, false),
            rhLatestSlot,
            0uL
        )
        assertEquals(nativeThreshold, nativeVerifiedAtSlot.summary.provenThreshold)
        assertEquals(1u, nativeVerifiedAtSlot.summary.subProofCount)

        // Default nowUnix = null enforces wall-clock expiry fail-closed (expired proof MUST reject)
        val expiredProofJson = proveThresholdBalanceFromStoreFfi(
            FfiProveHoldingsParams(
                spendSk = alice.spendSk,
                storeJson = aliceStoreJson,
                rootHistoryAccountData = rhRawBytes,
                mint = wsolMintB58,
                minThreshold = nativeThreshold,
                verifierDomain = "gateway.audren.xyz",
                challenge = gwChal,
                expiresAtUnix = 1uL
            )
        )
        assertFailsWith<AudrenFfiException> {
            verifyThresholdBalanceProofCryptoFfi(
                expiredProofJson,
                FfiBalanceProofExpectation(
                    programId = pid,
                    mint = wsolMintB58,
                    minThreshold = nativeThreshold,
                    verifierDomain = "gateway.audren.xyz",
                    challenge = gwChal
                )
            )
        }

        // v1.7.0 RootCheckpoint PDA, decoder, ArchiveRoot, separate rent_payer + dynamic_memo Deposit,
        // prepareDynamicDepositForRecipientFfi redaction, and checkpoint-only Mode 3 verification!
        val cpv = v.getJSONObject("root_checkpoint")
        assertEquals(cpv.getLong("cu_limit_archive_root").toUInt(), recommendedCuLimitArchiveRootFfi())
        val cpSuperRoot = hexToBytes(cpv.getString("super_root_hex"))
        val cpPda = deriveRootCheckpointPda(pid, cpv.getLong("pool_id").toUInt(), cpSuperRoot)
        assertEquals(cpv.getJSONObject("pda").getString("address"), cpPda.address)
        assertEquals(cpv.getJSONObject("pda").getInt("bump").toUByte(), cpPda.bump)
        val cpRaw = hexToBytes(cpv.getString("raw_hex"))
        val cpDec = decodeRootCheckpoint(cpRaw)
        assertEquals(cpv.getLong("pool_id").toUInt(), cpDec.poolId)
        assertEquals(cpv.getLong("root_slot").toULong(), cpDec.rootSlot)
        assertEquals(cpv.getLong("archived_slot").toULong(), cpDec.archivedSlot)
        val s0Pk = v.getJSONObject("defi_session_0").getString("pubkey_b58")
        val s3Pk = v.getJSONObject("defi_session_3").getString("pubkey_b58")
        val archIx = buildArchiveRootIx(
            pid,
            s0Pk,
            cpv.getLong("pool_id").toUInt(),
            cpv.getInt("ring_kind").toUByte(),
            0u,
            cpSuperRoot
        )
        assertEquals(cpv.getString("archive_root_ix_hex"), bytesToHex(archIx.data))
        assertFalse(archIx.accounts[1].isWritable)
        val dynDep = prepareDynamicDepositForRecipientFfi(
            cpv.getString("dynamic_deposit_recipient_address"),
            hexToBytes(cpv.getString("dynamic_deposit_eph_secret_hex"))
        )
        assertEquals(cpv.getString("dynamic_deposit_stealth_owner_hex"), bytesToHex(dynDep.stealthOwner))
        assertEquals(cpv.getString("dynamic_deposit_blinding_hex"), bytesToHex(dynDep.blinding))
        assertEquals(cpv.getString("dynamic_deposit_memo_input_106_hex"), bytesToHex(dynDep.dynamicMemoInput106))
        assertTrue(dynDep.toString().contains("<REDACTED>"))
        val vaPda = deriveVaultAuthPda(pid, 0u)
        val depSepDyn = buildDepositIx(
            FfiDepositParams(
                programId = pid,
                depositor = s0Pk,
                poolId = 0u,
                mint = v.getJSONObject("asset_ids").getString("usdc_mint_b58"),
                sourceAccount = s3Pk,
                vaultAta = vaPda.address,
                tokenProg = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
                laneId = 2u,
                subPageSeq = 1uL,
                rootPageSeq = 0uL,
                memoPageSeq = 3uL,
                nextSubSeq = null,
                nextMemoSeq = null,
                nativeSol = false,
                feeFromAmount = false,
                amount = 1_000_000uL,
                stealthOwner = dynDep.stealthOwner,
                blinding = dynDep.blinding,
                memo106 = dynDep.dynamicMemoInput106,
                transferHookAccounts = emptyList(),
                rentPayer = s3Pk,
                dynamicMemo = true
            )
        )
        assertEquals(cpv.getString("deposit_sep_dyn_ix_hex"), bytesToHex(depSepDyn.data))
        assertFalse(depSepDyn.accounts[0].isWritable)
        assertTrue(depSepDyn.accounts[0].isSigner)
        val bpObj = v.getJSONObject("balance_proof")
        val bpJsonStr = bpObj.getJSONObject("proof").toString()
        val bpRpcAccs = balanceProofRpcAccountsFfi(bpJsonStr)
        assertEquals(listOf(cpPda.address), bpRpcAccs.checkpointPdas)
        val cpVerified = verifyThresholdBalanceProofOnChainWithCheckpointsFfi(
            bpJsonStr,
            FfiBalanceProofExpectation(
                programId = pid,
                mint = wsolMintB58,
                minThreshold = bpObj.getLong("min_threshold").toULong(),
                verifierDomain = bpObj.getString("verifier_domain"),
                challenge = hexToBytes(bpObj.getString("challenge_hex")),
                nowUnix = 1_900_000_000uL,
                requireExpiry = true
            ),
            null,
            listOf(cpRaw),
            listOf(false, false),
            cpv.getLong("archived_slot").toULong(),
            100uL
        )
        assertEquals(FfiRootVerificationSource.CHECKPOINT, cpVerified.roots[0].source)
        assertEquals(cpv.getLong("archived_slot").toULong(), cpVerified.roots[0].archivedSlot)

        // v1.7.0 CompactWalletStore lifecycle, Mode 1, offline witness, JoinSplit from store,
        // HRW decoys, excludeNullifiers, multi-asset portfolio verification, and <REDACTED> checks
        val storeSummary = compactStoreSummaryFfi(aliceStoreJson)
        assertEquals(16, storeSummary.lanes.size)
        assertEquals(1, storeSummary.notes.size)
        assertEquals(
            memo.getLong("amount").toULong(),
            storeSummary.balances.first { it.mint == wsolMintB58 }.amount
        )

        val sdProof = compactStoreExportSelectiveDisclosureProofFfi(aliceStoreJson, 2u, 5uL)
        assertEquals(memo.getLong("amount").toULong(), sdProof.amount)
        assertEquals(memo.getString("commitment_hex"), bytesToHex(sdProof.commitment))

        val witBatch = compactStoreBuildWitnessesFromRootHistoryFfi(
            aliceStoreJson,
            listOf(FfiNoteCoord(2u, 5uL)),
            rhRawBytes
        )
        assertEquals(1, witBatch.paths.size)
        assertEquals(20, witBatch.paths[0].positions.size)
        assertEquals(32, witBatch.superRoot.size)

        val prunedJson = compactStorePruneSealedBeforeRootHistoryFfi(aliceStoreJson, rhRawBytes)
        assertEquals(1, compactStoreSummaryFfi(prunedJson).notes.size)

        val laneIng = compactStoreIngestLanePagesFfi(
            aliceStoreJson,
            fvk,
            2u,
            emptyList(),
            emptyList(),
            emptyList()
        )
        assertEquals(0u, laneIng.discoveredCount)
        assertTrue(laneIng.toString().contains("storeJson=<REDACTED>"))
        val subIngJson = compactStoreIngestSubrootPagesFfi(laneIng.storeJson, 2u, emptyList())
        val nfIng = compactStoreIngestNullifierPagesFfi(subIngJson, 2u, emptyList())
        assertEquals(0u, nfIng.newlySpentCount)
        assertTrue(nfIng.toString().contains("storeJson=<REDACTED>"))

        val outSpec = FfiJoinSplitOutputSpec(
            stealthOwner = enc.stealthOwner,
            mint = wsolMintB58,
            amount = memo.getLong("amount").toULong(),
            blinding = enc.blinding
        )
        assertTrue(outSpec.toString().contains("blinding=<REDACTED>"))
        val jsParams = FfiProveJoinSplitFromStoreParams(
            spendSk = alice.spendSk,
            storeJson = aliceStoreJson,
            rootHistoryAccountData = rhRawBytes,
            inputNotes = listOf(FfiNoteCoord(2u, 5uL)),
            outputs = listOf(outSpec),
            publicAssetMint = null,
            publicAmountOut = 0uL,
            relayerFeeAmount = 0uL,
            ctxHash = ByteArray(32) { 0x11 },
            omitNf1 = true,
            seed32 = ByteArray(32) { 0x44 }
        )
        val jsParamsStr = jsParams.toString()
        assertTrue(jsParamsStr.contains("spendSk=<REDACTED>"))
        assertTrue(jsParamsStr.contains("storeJson=<REDACTED>"))
        assertTrue(jsParamsStr.contains("seed32=<REDACTED>"))
        val jsRes = compactStoreProveJoinsplitFfi(jsParams)
        assertTrue(verifyGroth16Proof192Ffi(jsRes.proof.proof192, jsRes.proof.publicInputHash))

        val nf0Bytes = hexToBytes(bpG16.getString("nf0_hex"))
        assertEquals(
            null,
            planThresholdBalanceProofFfi(
                aliceStoreJson,
                wsolMintB58,
                nativeThreshold,
                8u,
                null,
                listOf(nf0Bytes)
            )
        )

        val hrwDecoys = selectHrwSealedDecoysFfi(
            alice.nk,
            "memo".toByteArray(),
            1uL,
            listOf(FfiLaneSealedCount(0u, 8uL), FfiLaneSealedCount(2u, 8uL)),
            listOf(FfiLanePageCoord(2u, 1uL)),
            4u
        )
        assertEquals(3, hrwDecoys.size)
        assertFalse(hrwDecoys.contains(FfiLanePageCoord(2u, 1uL)))

        val portAccs = portfolioBalanceProofRpcAccountsFfi(listOf(nativeProofJson))
        assertEquals(v.getJSONObject("pdas").getJSONObject("roots").getString("address"), portAccs.rootsPda)
        assertEquals(1, portAccs.checkpointPdas.size)
        val portExp = FfiPortfolioHoldingsExpectation(
            programId = pid,
            poolId = 0u,
            claims = listOf(FfiPortfolioHoldingsClaim(wsolMintB58, nativeThreshold)),
            verifierDomain = "gateway.audren.xyz",
            challenge = gwChal,
            nowUnix = 1_900_000_000uL,
            requireExpiry = true
        )
        val portRes = verifyPortfolioHoldingsOnChainFfi(
            listOf(nativeProofJson),
            portExp,
            rhRawBytes,
            emptyList(),
            List(portAccs.nullifierPdas.size) { false },
            rhLatestSlot,
            0uL
        )
        assertEquals(1, portRes.claims.size)
        assertEquals(nativeThreshold, portRes.claims[0].summary.provenThreshold)
        // Fail-closed maxRootAgeSlots when verifiedAtSlot is null or 0uL (even when rootHistoryAccountData is supplied)
        assertFailsWith<AudrenFfiException> {
            verifyPortfolioHoldingsOnChainFfi(
                listOf(nativeProofJson),
                portExp,
                rhRawBytes,
                emptyList(),
                List(portAccs.nullifierPdas.size) { false },
                null,
                0uL
            )
        }
        assertFailsWith<AudrenFfiException> {
            verifyPortfolioHoldingsOnChainFfi(
                listOf(nativeProofJson),
                portExp,
                rhRawBytes,
                emptyList(),
                List(portAccs.nullifierPdas.size) { false },
                0uL,
                0uL
            )
        }
        // Fail-closed maxRootAgeSlots when both rootHistoryAccountData & verifiedAtSlot are null
        assertFailsWith<AudrenFfiException> {
            verifyPortfolioHoldingsOnChainFfi(
                listOf(bpJsonStr),
                FfiPortfolioHoldingsExpectation(
                    programId = pid,
                    poolId = 0u,
                    claims = listOf(
                        FfiPortfolioHoldingsClaim(wsolMintB58, bpObj.getLong("min_threshold").toULong())
                    ),
                    verifierDomain = bpObj.getString("verifier_domain"),
                    challenge = hexToBytes(bpObj.getString("challenge_hex")),
                    nowUnix = 1_900_000_000uL,
                    requireExpiry = true
                ),
                null,
                listOf(cpRaw),
                listOf(false, false),
                null,
                100uL
            )
        }

        // Payment URI & aud1... address validation cross-SDK conformance
        val pu = v.getJSONObject("payment_uri")
        val puAddr = pu.getString("address")
        assertTrue(isValidAudrenAddress(puAddr))
        assertTrue(isValidAudrenAddress(puAddr.uppercase()))
        assertFalse(isValidAudrenAddress("not-an-aud1-address"))
        val builtUri = buildAudrenPaymentUri(
            FfiPaymentUriParams(
                address = puAddr,
                mint = pu.getString("mint_b58"),
                amount = pu.getLong("amount").toULong(),
                paymentId = pu.getString("payment_id_display"),
                paymentIdBytes = null,
                label = pu.getString("label")
            )
        )
        assertEquals(pu.getString("canonical_uri"), builtUri)
        val parsedUri = parseAudrenPaymentUri(builtUri)
        assertEquals(puAddr, parsedUri.address)
        assertEquals(pu.getString("mint_b58"), parsedUri.mint)
        assertEquals(pu.getLong("amount").toULong(), parsedUri.amount)
        assertEquals(pu.getString("payment_id_hex"), bytesToHex(parsedUri.paymentIdBytes!!))
        assertEquals(pu.getString("payment_id_display"), parsedUri.paymentIdDisplay)
        assertEquals(pu.getString("label"), parsedUri.label)

        val builtEdgeUri = buildAudrenPaymentUri(
            FfiPaymentUriParams(
                address = puAddr,
                mint = null,
                amount = null,
                paymentId = null,
                paymentIdBytes = hexToBytes(pu.getString("edge_0x_payment_id_hex")),
                label = null
            )
        )
        assertEquals(pu.getString("edge_0x_uri"), builtEdgeUri)
        val parsedEdgeUri = parseAudrenPaymentUri(builtEdgeUri)
        assertEquals(pu.getString("edge_0x_payment_id_hex"), bytesToHex(parsedEdgeUri.paymentIdBytes!!))
        assertEquals(pu.getString("edge_0x_payment_id_display"), parsedEdgeUri.paymentIdDisplay)
        assertFailsWith<AudrenFfiException> {
            parseAudrenPaymentUri("https://audren.xyz/demo/?to=$puAddr")
        }

        // Portable Bearer Note Capability (`audren-bearer/v1`, `audb1...`) cross-SDK conformance
        val bv = v.getJSONObject("bearer")
        val bSecret = deriveBearerSeedFfi(
            hexToBytes(bv.getString("master_seed_hex")),
            bv.getLong("bearer_index").toUInt()
        )
        assertEquals(bv.getString("secret_hex"), bytesToHex(bSecret))
        val bKeys = deriveBearerKeysFfi(bSecret)
        val bKeysVec = bv.getJSONObject("keys")
        assertEquals(bKeysVec.getString("spend_sk_hex"), bytesToHex(bKeys.spendSk))
        assertEquals(bKeysVec.getString("spend_pk_hex"), bytesToHex(bKeys.spendPk))
        assertEquals(bKeysVec.getString("nk_hex"), bytesToHex(bKeys.nk))
        assertEquals(bKeysVec.getString("address"), bKeys.address)

        val bPrep = prepareBearerNoteFfi(
            bSecret,
            hexToBytes(bv.getString("rand_32_hex")),
            bv.getLong("amount").toULong(),
            hexToBytes(bv.getString("mint_hex")),
            hexToBytes(bv.getString("payment_id_hex"))
        )
        assertEquals(bv.getString("stealth_owner_hex"), bytesToHex(bPrep.stealthOwner))
        assertEquals(bv.getString("tweak_hex"), bytesToHex(bPrep.tweak))
        assertEquals(bv.getString("blinding_hex"), bytesToHex(bPrep.blinding))
        assertEquals(bv.getString("commitment_hex"), bytesToHex(bPrep.commitment))
        assertEquals(bv.getString("memo_106_hex"), bytesToHex(bPrep.memo106))

        val bDynPrep = prepareDynamicBearerDepositFfi(
            bSecret,
            hexToBytes(bv.getString("dyn_rand_32_hex"))
        )
        assertEquals(bv.getString("dyn_stealth_owner_hex"), bytesToHex(bDynPrep.stealthOwner))
        assertEquals(bv.getString("dyn_tweak_hex"), bytesToHex(bDynPrep.tweak))
        assertEquals(bv.getString("dyn_blinding_hex"), bytesToHex(bDynPrep.blinding))
        assertEquals(bv.getString("dyn_memo_head_34_hex"), bytesToHex(bDynPrep.dynMemoHead34))
        assertEquals(bv.getString("dyn_mask_72_hex"), bytesToHex(bDynPrep.dynMask72))
        assertEquals(bv.getString("dynamic_memo_input_106_hex"), bytesToHex(bDynPrep.dynamicMemoInput106))

        val bPoolId = bv.getLong("pool_id").toUInt()
        val bLaneId = bv.getInt("lane_id").toUByte()
        val bLeafIdx = bv.getLong("leaf_index").toULong()
        val encParams = FfiEncodeBearerNoteParams(
            network = FfiBearerNetwork.MAINNET,
            poolId = bPoolId,
            laneId = bLaneId,
            leafIndex = bLeafIdx,
            secret = bSecret
        )
        val bToken = encodeBearerNoteFfi(encParams)
        assertEquals(bv.getString("token"), bToken)
        assertEquals(bv.getString("claim_uri"), buildBearerClaimUriFfi(bToken, null))
        assertEquals(
            bv.getString("web_claim_uri"),
            buildBearerClaimUriFfi(bToken, "https://claim.example.org/v1")
        )
        assertTrue(isValidBearerNoteFfi(bToken))
        assertTrue(isValidBearerNoteFfi(bv.getString("claim_uri")))
        assertTrue(isValidBearerNoteFfi(bv.getString("web_claim_uri")))
        val invArr = bv.getJSONArray("invalid_tokens")
        for (i in 0 until invArr.length()) {
            val bad = invArr.getString(i)
            assertFalse(isValidBearerNoteFfi(bad), "expected invalid bearer token: $bad")
            assertFailsWith<AudrenFfiException> { decodeBearerNoteFfi(bad) }
        }

        val bDecoded = decodeBearerNoteFfi(bv.getString("web_claim_uri"))
        assertEquals(bToken, bDecoded.token)
        assertEquals(FfiBearerNetwork.MAINNET, bDecoded.network)
        assertEquals(bPoolId, bDecoded.poolId)
        assertEquals(bLaneId, bDecoded.laneId)
        assertEquals(bLeafIdx, bDecoded.leafIndex)
        assertEquals(bv.getString("secret_hex"), bytesToHex(bDecoded.secret))

        val strictPages = planBearerInspectPagesFfi(bToken, pid, true, 4u)
        val expStrictPages = (0 until bv.getJSONArray("strict_page_addresses").length()).map {
            bv.getJSONArray("strict_page_addresses").getString(it)
        }
        assertEquals(expStrictPages, strictPages.addresses)
        assertEquals(bv.getLong("strict_target_subtree_index").toUInt(), strictPages.targetSubtreeIndex)
        assertEquals(bv.getLong("strict_target_memo_index").toUInt(), strictPages.targetMemoIndex)

        val fastPages = planBearerInspectPagesFfi(bToken, pid, false, 4u)
        val expFastPages = (0 until bv.getJSONArray("fast_page_addresses").length()).map {
            bv.getJSONArray("fast_page_addresses").getString(it)
        }
        assertEquals(expFastPages, fastPages.addresses)

        // Synthetic SubtreePage + MemoPage offline PQ inspection & sender recovery
        val subSeq = bv.getLong("leaf_index") / 256L
        val subSlot = (bv.getLong("leaf_index") % 256L).toInt()
        val memoSeq = bv.getLong("leaf_index") / 96L
        val memoSlot = (bv.getLong("leaf_index") % 96L).toInt()

        val subPage = ByteArray(8_256)
        "AUD1SB01".toByteArray().copyInto(subPage, 0)
        subPage[8] = bLaneId.toByte()
        val subCount = subSlot + 1
        subPage[10] = (subCount and 0xff).toByte()
        subPage[11] = ((subCount ushr 8) and 0xff).toByte()
        val poolInt = bPoolId.toInt()
        for (i in 0 until 4) subPage[12 + i] = ((poolInt ushr (i * 8)) and 0xff).toByte()
        for (i in 0 until 8) subPage[16 + i] = ((subSeq ushr (i * 8)) and 0xff).toByte()
        bPrep.commitment.copyInto(subPage, 64 + subSlot * 32)

        val memoPage = ByteArray(10_240)
        "AUD1MM01".toByteArray().copyInto(memoPage, 0)
        memoPage[8] = bLaneId.toByte()
        val memoCount = memoSlot + 1
        memoPage[10] = (memoCount and 0xff).toByte()
        memoPage[11] = ((memoCount ushr 8) and 0xff).toByte()
        for (i in 0 until 4) memoPage[12 + i] = ((poolInt ushr (i * 8)) and 0xff).toByte()
        for (i in 0 until 8) memoPage[16 + i] = ((memoSeq ushr (i * 8)) and 0xff).toByte()
        bPrep.memo106.copyInto(memoPage, 64 + memoSlot * 2, 0, 2)
        bPrep.memo106.copyInto(memoPage, 256 + memoSlot * 32, 2, 34)
        bPrep.memo106.copyInto(memoPage, 3328 + memoSlot * 72, 34, 106)

        val bInspected = verifyBearerNoteFromAccountsFfi(bToken, subPage, memoPage, false, pid)
        assertEquals(FfiBearerNoteStatus.UNCLAIMED, bInspected.status)
        assertEquals(bv.getLong("amount").toULong(), bInspected.amount)
        assertEquals(bv.getString("mint_b58"), bInspected.mintB58)
        assertEquals(bv.getString("payment_id_display"), bInspected.paymentIdDisplay)
        assertEquals(bv.getString("nullifier_hex"), bytesToHex(bInspected.nullifier))
        assertEquals(bv.getString("nullifier_pda"), bInspected.nullifierPda)

        val bSpent = verifyBearerNoteFromAccountsFfi(bToken, subPage, memoPage, true, pid)
        assertEquals(FfiBearerNoteStatus.SPENT, bSpent.status)

        val strictNfs = planBearerInspectNullifiersFfi(bToken, bInspected.nullifier, pid, true, null)
        val expStrictNfs = (0 until bv.getJSONArray("strict_nullifier_addresses").length()).map {
            bv.getJSONArray("strict_nullifier_addresses").getString(it)
        }
        assertEquals(expStrictNfs, strictNfs.addresses)
        assertEquals(bv.getLong("strict_target_nullifier_index").toUInt(), strictNfs.targetNullifierIndex)

        val fastNfs = planBearerInspectNullifiersFfi(bToken, bInspected.nullifier, pid, false, null)
        val expFastNfs = (0 until bv.getJSONArray("fast_nullifier_addresses").length()).map {
            bv.getJSONArray("fast_nullifier_addresses").getString(it)
        }
        assertEquals(expFastNfs, fastNfs.addresses)

        val recovered = scanPagesForBearerSecretFfi(bSecret, bPoolId, bLaneId, subPage, memoPage)
        assertEquals(bLeafIdx, recovered?.leafIndex)
        assertEquals(bv.getString("nullifier_hex"), bytesToHex(recovered!!.nullifier))

        // Secret redaction on all 5 new secret-bearing bearer data classes
        for (str in listOf(
            encParams.toString(),
            bDecoded.toString(),
            bPrep.toString(),
            bDynPrep.toString(),
            bInspected.toString()
        )) {
            assertTrue(str.contains("<REDACTED>"), "expected <REDACTED> in $str")
            assertFalse(str.contains(bToken))
        }
    }
}
