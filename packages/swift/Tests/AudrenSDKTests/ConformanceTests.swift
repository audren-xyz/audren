import Foundation
import XCTest
@testable import AudrenSDK

private struct KeyVector: Decodable {
    let seed_hex: String
    let spend_sk_hex: String
    let spend_pk_hex: String
    let nk_hex: String
    let view_sk_hex: String
    let view_pk_hex: String
    let address: String
}

private struct DefiSessionVector: Decodable {
    let session_index: UInt32
    let secret_seed_hex: String
    let pubkey_b58: String
}

private struct PdaEntry: Decodable {
    let address: String
    let bump: UInt8
}

private struct PdaVectors: Decodable {
    let pool_id: UInt32
    let lane_id: UInt8
    let page_seq: UInt64
    let shard_id: UInt8
    let nullifier_hex: String
    let pool: PdaEntry
    let vault_auth: PdaEntry
    let lane: PdaEntry
    let lane_rent: PdaEntry
    let subtree: PdaEntry
    let subroot: PdaEntry
    let memo: PdaEntry
    let nf_page: PdaEntry
    let roots: PdaEntry
    let nullifier: PdaEntry
    let escrow: PdaEntry
    let unwrap: PdaEntry
    let guardian: PdaEntry
    let vault_guard_wsol: PdaEntry
}

private struct AssetIdVectors: Decodable {
    let wsol_asset_id_hex: String
    let usdc_mint_b58: String
    let usdc_asset_id_hex: String
}

private struct MemoVector: Decodable {
    let eph_secret_hex: String
    let amount: UInt64
    let mint_hex: String
    let payment_id_hex: String
    let tweak_hex: String
    let blinding_hex: String
    let stealth_owner_hex: String
    let commitment_hex: String
    let memo_106_hex: String
    let dyn_eph_secret_hex: String
    let dyn_tweak_hex: String
    let dyn_blinding_hex: String
    let dyn_head_34_hex: String
    let dyn_mask_72_hex: String
    let dyn_amount: UInt64
    let dyn_mint_hex: String
    let dyn_commitment_hex: String
    let dyn_stamped_memo_106_hex: String
}

private struct LowOrderX25519Vectors: Decodable {
    let all_zero_epk_hex: String
    let order_8_epk_hex: String
}

private struct SelectiveDisclosureVector: Decodable {
    let pool_id: UInt32
    let lane_id: UInt8
    let leaf_index: UInt64
    let stealth_owner: [UInt8]
    let mint: [UInt8]
    let amount: UInt64
    let blinding: [UInt8]
    let commitment: [UInt8]
}

private struct CtxHashVectors: Decodable {
    let transact_private_ctx_hash_hex: String
    let transact_wsol_unwrap_ctx_hash_hex: String
    let exec_fee_on_output_ctx_hash_hex: String
}

private struct Groth16Vector: Decodable {
    let vk_id: UInt8
    let super_root_hex: String
    let out0_stealth_owner_hex: String
    let out1_stealth_owner_hex: String
    let nf0_hex: String
    let nf1_hex: String
    let cm0_hex: String
    let cm1_hex: String
    let cm2_hex: String
    let public_input_hash_hex: String
    let proof_192_hex: String
}

private struct PoolStateVector: Decodable {
    let raw_hex: String
    let pool_id: UInt32
    let active_lanes: UInt8
    let root_epoch_interval: UInt64
    let note_rent_fee: UInt64
    let nf_rent_fee: UInt64
    let paused: UInt8
    let pending_authority_b58: String
    let authority_epoch: UInt32
}

private struct SelfMemoVector: Decodable {
    let self_memo_key_hex: String
    let decoy_key_hex: String
    let ephemeral_seed_hex: String
    let amount: UInt64
    let mint_hex: String
    let payment_id_hex: String
    let tweak_hex: String
    let blinding_hex: String
    let stealth_owner_hex: String
    let commitment_hex: String
    let memo_106_hex: String
    let dyn_ephemeral_seed_hex: String
    let dyn_tweak_hex: String
    let dyn_blinding_hex: String
    let dyn_head_34_hex: String
    let dyn_mask_72_hex: String
    let dyn_amount: UInt64
    let dyn_mint_hex: String
    let dyn_commitment_hex: String
    let dyn_stamped_memo_106_hex: String
}

private struct BlastRadiusVector: Decodable {
    let pause_open: UInt8
    let pause_soft: UInt8
    let pause_hard_freeze: UInt8
    let tag_trip_soundness_canary: UInt8
    let err_outflow_cap_exceeded: UInt32
    let soundness_canary_public_input_hex: String
    let guardian_raw_hex: String
    let guardian_b58: String
    let guardian_bump: UInt8
    let guardian_authority_epoch: UInt32
    let vault_guard_raw_hex: String
    let vault_guard_bump: UInt8
    let vault_guard_enabled: Bool
    let vault_guard_max_outflow: UInt64
    let vault_guard_window_slots: UInt64
    let vault_guard_used_outflow: UInt64
    let vault_guard_last_slot: UInt64
    let vault_guard_max_single_tx: UInt64
    let vault_guard_eval_slot: UInt64
    let vault_guard_eval_amount: UInt64
    let vault_guard_expected_decayed_used: UInt64
    let vault_guard_expected_new_used: UInt64
    let vault_guard_expected_new_slot: UInt64
}

private struct RootHistoryVector: Decodable {
    let raw_hex: String
    let account_len: Int
    let magic: String
    let slot_ring_len: Int
    let epoch_ring_len: Int
    let default_epoch_interval: UInt64
    let tag_init_root_history: UInt8
    let err_invalid_root_ring: UInt32
    let err_root_index_out_of_bounds: UInt32
    let err_root_history_mismatch: UInt32
    let pool_id: UInt32
    let bump: UInt8
    let slot_cursor: UInt16
    let epoch_cursor: UInt16
    let slot_count: UInt16
    let epoch_count: UInt16
    let latest_slot: UInt64
    let stable_epoch_id: UInt64
    let stable_slot: UInt64
    let epoch_interval: UInt64
    let latest_super_root_hex: String
    let stable_super_root_hex: String
    let lane2_leaf_count: UInt64
}

private struct BalanceProofSubVector: Codable {
    let subThreshold: String
    let superRootHex: String
    let rootRingKind: UInt8
    let rootRingIdx: UInt16
    let nullifiersHex: [String]
    let outCommitmentsHex: [String]
    let proofHex: String
}

private struct BalanceProofObjVector: Codable {
    let schema: String
    let programId: String
    let poolId: UInt32
    let vkId: UInt8
    let mint: String
    let minThreshold: String
    let verifierDomain: String
    let challengeHex: String
    let expiresAtUnix: UInt64
    let proofs: [BalanceProofSubVector]
}

private struct BalanceProofVector: Decodable {
    let ctx_hash_hex: String
    let verifier_domain: String
    let challenge_hex: String
    let expires_at_unix: UInt64
    let min_threshold: UInt64
    let header_b64url: String
    let proof: BalanceProofObjVector
}

private struct RootCheckpointVector: Decodable {
    let tag_archive_root: UInt8
    let cu_limit_archive_root: UInt32
    let deposit_flag_separate_rent_payer: UInt8
    let deposit_flag_dynamic_memo: UInt8
    let account_len: Int
    let magic: String
    let pda: PdaEntry
    let raw_hex: String
    let pool_id: UInt32
    let ring_kind: UInt8
    let super_root_hex: String
    let root_slot: UInt64
    let archived_slot: UInt64
    let archive_root_ix_hex: String
    let open_page_ix_hex: String
    let deposit_sep_dyn_ix_hex: String
    let dynamic_deposit_recipient_address: String
    let dynamic_deposit_eph_secret_hex: String
    let dynamic_deposit_stealth_owner_hex: String
    let dynamic_deposit_blinding_hex: String
    let dynamic_deposit_memo_input_106_hex: String
}

private struct PaymentUriVector: Decodable {
    let address: String
    let mint_b58: String
    let amount: UInt64
    let payment_id_hex: String
    let payment_id_display: String
    let label: String
    let canonical_uri: String
    let edge_0x_payment_id_hex: String
    let edge_0x_payment_id_display: String
    let edge_0x_uri: String
}

private struct BearerVector: Decodable {
    let master_seed_hex: String
    let bearer_index: UInt32
    let secret_hex: String
    let keys: KeyVector
    let network: String
    let pool_id: UInt32
    let lane_id: UInt8
    let leaf_index: UInt64
    let global_leaf_index: UInt64
    let token: String
    let claim_uri: String
    let web_claim_uri: String
    let rand_32_hex: String
    let amount: UInt64
    let mint_hex: String
    let mint_b58: String
    let payment_id_hex: String
    let payment_id_display: String
    let stealth_owner_hex: String
    let tweak_hex: String
    let blinding_hex: String
    let commitment_hex: String
    let memo_106_hex: String
    let dyn_rand_32_hex: String
    let dyn_stealth_owner_hex: String
    let dyn_tweak_hex: String
    let dyn_blinding_hex: String
    let dyn_memo_head_34_hex: String
    let dyn_mask_72_hex: String
    let dynamic_memo_input_106_hex: String
    let nullifier_hex: String
    let nullifier_pda: String
    let strict_page_addresses: [String]
    let strict_target_subtree_index: UInt32
    let strict_target_memo_index: UInt32
    let fast_page_addresses: [String]
    let strict_nullifier_addresses: [String]
    let strict_target_nullifier_index: UInt32
    let fast_nullifier_addresses: [String]
    let invalid_tokens: [String]
}

private struct ConformanceVectors: Decodable {
    let protocol_version: UInt8
    let program_id: String
    let alice: KeyVector
    let alice_sub1: KeyVector
    let bob: KeyVector
    let defi_session_0: DefiSessionVector
    let defi_session_3: DefiSessionVector
    let asset_ids: AssetIdVectors
    let pdas: PdaVectors
    let memo: MemoVector
    let self_memo: SelfMemoVector
    let low_order_x25519: LowOrderX25519Vectors
    let selective_disclosure: SelectiveDisclosureVector
    let balance_proof: BalanceProofVector
    let ctx_hashes: CtxHashVectors
    let groth16: Groth16Vector
    let pool_state: PoolStateVector
    let blast_radius: BlastRadiusVector
    let root_history: RootHistoryVector
    let root_checkpoint: RootCheckpointVector
    let payment_uri: PaymentUriVector
    let bearer: BearerVector
}

private func hexToData(_ hex: String) -> Data {
    var data = Data(capacity: hex.count / 2)
    var idx = hex.startIndex
    while idx < hex.endIndex {
        let next = hex.index(idx, offsetBy: 2)
        data.append(UInt8(hex[idx..<next], radix: 16)!)
        idx = next
    }
    return data
}

private func dataToHex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

private func loadVectors() throws -> ConformanceVectors {
    let testFile = URL(fileURLWithPath: #filePath)
    let repoRoot = testFile
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
    let url = repoRoot.appendingPathComponent("spec/test-vectors.json")
    return try JSONDecoder().decode(ConformanceVectors.self, from: Data(contentsOf: url))
}

final class ConformanceTests: XCTestCase {
    func testConformanceVectors() throws {
        let v = try loadVectors()

        XCTAssertEqual(protocolVersion(), v.protocol_version)
        XCTAssertEqual(canonicalProgramId(), v.program_id)

        // 1. Keys, Subaccounts, FVK, BIP-350 Bech32m aud1 Address, DeFi Sessions
        let aliceSeed = hexToData(v.alice.seed_hex)
        let alice = try deriveKeysFromSeed(seed: aliceSeed)
        XCTAssertEqual(dataToHex(alice.spendSk), v.alice.spend_sk_hex)
        XCTAssertEqual(dataToHex(alice.spendPk), v.alice.spend_pk_hex)
        XCTAssertEqual(dataToHex(alice.nk), v.alice.nk_hex)
        XCTAssertEqual(dataToHex(alice.viewSk), v.alice.view_sk_hex)
        XCTAssertEqual(dataToHex(alice.viewPk), v.alice.view_pk_hex)
        XCTAssertEqual(alice.address, v.alice.address)

        let decoded = try decodeAudrenAddress(encoded: alice.address)
        XCTAssertEqual(dataToHex(decoded[0]), v.alice.spend_pk_hex)
        XCTAssertEqual(dataToHex(decoded[1]), v.alice.view_pk_hex)

        let sub1 = try deriveSubaccountKeys(seed: aliceSeed, accountIndex: 1)
        XCTAssertEqual(sub1.address, v.alice_sub1.address)

        let fvk = try exportFullViewingKey(seed: aliceSeed)
        XCTAssertEqual(dataToHex(fvk.nk), v.alice.nk_hex)

        let sess0 = try deriveDefiSessionKeypair(seed: aliceSeed, sessionIndex: 0)
        XCTAssertEqual(sess0.pubkeyB58, v.defi_session_0.pubkey_b58)
        let sess3 = try deriveDefiSessionKeypair(seed: aliceSeed, sessionIndex: 3)
        XCTAssertEqual(sess3.pubkeyB58, v.defi_session_3.pubkey_b58)

        // Secret-redacted CustomStringConvertible / CustomDebugStringConvertible descriptions
        for desc in [
            String(describing: alice),
            String(reflecting: alice),
            String(describing: fvk),
            String(reflecting: fvk),
            String(describing: sess0),
            String(reflecting: sess0),
        ] {
            XCTAssertTrue(desc.contains("<REDACTED>"))
        }
        XCTAssertFalse(String(describing: alice).contains(v.alice.spend_sk_hex))
        XCTAssertFalse(String(reflecting: alice).contains(v.alice.view_sk_hex))
        XCTAssertFalse(String(reflecting: fvk).contains(v.alice.view_sk_hex))
        XCTAssertFalse(String(reflecting: fvk).contains(v.alice.nk_hex))
        XCTAssertFalse(String(reflecting: sess0).contains(dataToHex(sess0.secretSeed)))

        // 2. Asset ID & 14 Canonical v1 PDAs
        let wsolMint = hexToData(v.memo.mint_hex)
        XCTAssertEqual(
            dataToHex(try deriveAssetIdBytes(mintBytes: wsolMint)),
            v.asset_ids.wsol_asset_id_hex
        )
        let pid = v.program_id
        let nf = hexToData(v.pdas.nullifier_hex)
        XCTAssertEqual(try derivePoolPda(programId: pid, poolId: v.pdas.pool_id).address, v.pdas.pool.address)
        XCTAssertEqual(try deriveVaultAuthPda(programId: pid, poolId: v.pdas.pool_id).address, v.pdas.vault_auth.address)
        XCTAssertEqual(try deriveLanePda(programId: pid, poolId: v.pdas.pool_id, laneId: v.pdas.lane_id).address, v.pdas.lane.address)
        XCTAssertEqual(try deriveLaneRentPda(programId: pid, poolId: v.pdas.pool_id, laneId: v.pdas.lane_id).address, v.pdas.lane_rent.address)
        XCTAssertEqual(try deriveSubtreePda(programId: pid, poolId: v.pdas.pool_id, laneId: v.pdas.lane_id, pageSeq: v.pdas.page_seq).address, v.pdas.subtree.address)
        XCTAssertEqual(try deriveSubrootPda(programId: pid, poolId: v.pdas.pool_id, laneId: v.pdas.lane_id, rootPageSeq: v.pdas.page_seq).address, v.pdas.subroot.address)
        XCTAssertEqual(try deriveMemoPda(programId: pid, poolId: v.pdas.pool_id, laneId: v.pdas.lane_id, pageSeq: v.pdas.page_seq).address, v.pdas.memo.address)
        XCTAssertEqual(try deriveNfPagePda(programId: pid, poolId: v.pdas.pool_id, laneId: v.pdas.lane_id, pageSeq: v.pdas.page_seq).address, v.pdas.nf_page.address)
        let rootsPda = try deriveRootsPda(programId: pid, poolId: v.pdas.pool_id)
        XCTAssertEqual(rootsPda.address, v.pdas.roots.address)
        XCTAssertEqual(rootsPda.bump, v.pdas.roots.bump)
        XCTAssertEqual(try deriveNullifierPda(programId: pid, poolId: v.pdas.pool_id, nullifier: nf).address, v.pdas.nullifier.address)
        XCTAssertEqual(try deriveEscrowPda(programId: pid, poolId: v.pdas.pool_id, shardId: v.pdas.shard_id).address, v.pdas.escrow.address)
        XCTAssertEqual(try deriveUnwrapPda(programId: pid, poolId: v.pdas.pool_id, nf0: nf).address, v.pdas.unwrap.address)
        XCTAssertEqual(try deriveGuardianPda(programId: pid, poolId: v.pdas.pool_id).address, v.pdas.guardian.address)
        XCTAssertEqual(
            try deriveVaultGuardPda(programId: pid, poolId: v.pdas.pool_id, mint: "So11111111111111111111111111111111111111112").address,
            v.pdas.vault_guard_wsol.address
        )

        // 3. Versioned 106 B Memo Crypto + FVK Commitment Verify + Low-Order X25519 + Mode 1 Selective Disclosure
        let paymentId = hexToData(v.memo.payment_id_hex)
        let enc = try encryptNoteMemo(
            recipientSpendPk: alice.spendPk,
            recipientViewPk: alice.viewPk,
            ephSecret: hexToData(v.memo.eph_secret_hex),
            amount: v.memo.amount,
            mint: wsolMint,
            paymentId: paymentId
        )
        XCTAssertEqual(dataToHex(enc.memo106), v.memo.memo_106_hex)
        XCTAssertEqual(dataToHex(enc.commitment), v.memo.commitment_hex)

        let dec = try decryptAndVerifyMemoEntry(fvk: fvk, memo106: enc.memo106, onchainCommitment: enc.commitment)
        XCTAssertNotNil(dec)
        XCTAssertEqual(dec?.amount, v.memo.amount)
        XCTAssertEqual(dec?.paymentId, paymentId)

        XCTAssertFalse(try checkMemoViewTag(fvk: fvk, viewTag: Data([0, 0]), epk: hexToData(v.low_order_x25519.all_zero_epk_hex)))
        XCTAssertFalse(try checkMemoViewTag(fvk: fvk, viewTag: Data([0, 0]), epk: hexToData(v.low_order_x25519.order_8_epk_hex)))

        let dynM = try prepareDynamicNoteMemo(
            recipientViewPk: hexToData(v.bob.view_pk_hex),
            ephSecret: hexToData(v.memo.dyn_eph_secret_hex)
        )
        XCTAssertEqual(dataToHex(dynM.dynHead34), v.memo.dyn_head_34_hex)
        XCTAssertEqual(dataToHex(dynM.dynMask72), v.memo.dyn_mask_72_hex)

        // Track 2: PQ symmetric self-memos & nk-rooted decoy key
        XCTAssertEqual(dataToHex(try deriveSelfMemoKey(nk: alice.nk)), v.self_memo.self_memo_key_hex)
        XCTAssertEqual(dataToHex(try deriveDecoyKey(nk: alice.nk)), v.self_memo.decoy_key_hex)
        let selfEnc = try encryptSelfNoteMemo(
            spendPk: alice.spendPk,
            nk: alice.nk,
            ephemeralSeed: hexToData(v.self_memo.ephemeral_seed_hex),
            amount: v.self_memo.amount,
            mint: hexToData(v.self_memo.mint_hex),
            paymentId: hexToData(v.self_memo.payment_id_hex)
        )
        XCTAssertEqual(dataToHex(selfEnc.memo106), v.self_memo.memo_106_hex)
        XCTAssertEqual(dataToHex(selfEnc.commitment), v.self_memo.commitment_hex)
        let selfDec = try decryptAndVerifyMemoEntry(fvk: fvk, memo106: selfEnc.memo106, onchainCommitment: selfEnc.commitment)
        XCTAssertEqual(selfDec?.amount, v.self_memo.amount)
        let selfDyn = try prepareDynamicSelfNoteMemo(
            nk: alice.nk,
            ephemeralSeed: hexToData(v.self_memo.dyn_ephemeral_seed_hex)
        )
        XCTAssertEqual(dataToHex(selfDyn.dynHead34), v.self_memo.dyn_head_34_hex)
        XCTAssertEqual(dataToHex(selfDyn.dynMask72), v.self_memo.dyn_mask_72_hex)
        let selfDynDec = try decryptAndVerifyMemoEntry(
            fvk: fvk,
            memo106: hexToData(v.self_memo.dyn_stamped_memo_106_hex),
            onchainCommitment: hexToData(v.self_memo.dyn_commitment_hex)
        )
        XCTAssertEqual(selfDynDec?.isDynamic, true)
        XCTAssertEqual(selfDynDec?.amount, v.self_memo.dyn_amount)

        // Round-3 Audit regression: non-canonical bit-255 epk rejection + fail-closed invalid FVK
        var badEpkSelfMemo = hexToData(v.self_memo.memo_106_hex)
        badEpkSelfMemo[33] |= 0x80
        XCTAssertNil(try decryptAndVerifyMemoEntry(
            fvk: fvk,
            memo106: badEpkSelfMemo,
            onchainCommitment: hexToData(v.self_memo.commitment_hex)
        ))
        XCTAssertFalse(try checkMemoViewTag(
            fvk: fvk,
            viewTag: Data(badEpkSelfMemo[0..<2]),
            epk: Data(badEpkSelfMemo[2..<34])
        ))
        let zeroNkFvk = FfiFullViewingKey(spendPk: fvk.spendPk, nk: Data(repeating: 0, count: 32), viewSk: fvk.viewSk, viewPk: fvk.viewPk)
        XCTAssertThrowsError(try checkMemoViewTag(
            fvk: zeroNkFvk,
            viewTag: Data(selfEnc.memo106[0..<2]),
            epk: Data(selfEnc.memo106[2..<34])
        ))
        XCTAssertThrowsError(try decryptAndVerifyMemoEntry(
            fvk: zeroNkFvk,
            memo106: selfEnc.memo106,
            onchainCommitment: selfEnc.commitment
        ))
        let badPkFvk = FfiFullViewingKey(
            spendPk: hexToData("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"),
            nk: fvk.nk,
            viewSk: fvk.viewSk,
            viewPk: fvk.viewPk
        )
        XCTAssertThrowsError(try decryptAndVerifyMemoEntry(
            fvk: badPkFvk,
            memo106: selfEnc.memo106,
            onchainCommitment: selfEnc.commitment
        ))

        let sd = FfiSelectiveDisclosureProof(
            poolId: v.selective_disclosure.pool_id,
            laneId: v.selective_disclosure.lane_id,
            leafIndex: v.selective_disclosure.leaf_index,
            stealthOwner: Data(v.selective_disclosure.stealth_owner),
            mint: Data(v.selective_disclosure.mint),
            amount: v.selective_disclosure.amount,
            blinding: Data(v.selective_disclosure.blinding),
            commitment: Data(v.selective_disclosure.commitment)
        )
        XCTAssertTrue(try verifySelectiveDisclosureProof(proof: sd, onchainSubtreeLeaf: enc.commitment))

        // 4. Context Hash & Account Decoders
        let ctxPriv = try computeTransactCtxHashFfi(params: FfiTransactCtxHashParams(
            programId: pid,
            poolId: 0,
            vkId: 0,
            outLaneId: 2,
            outputMask: 0b111,
            assetMode: 0,
            unwrapWsol: false,
            recipient: nil,
            relayerFeeRecipient: nil,
            publicAssetId: Data(repeating: 0, count: 32),
            publicAmountOut: 0,
            relayerFeeAmount: 0,
            memosBytes: enc.memo106
        ))
        XCTAssertEqual(dataToHex(ctxPriv), v.ctx_hashes.transact_private_ctx_hash_hex)

        let ps = try decodePoolStateAccount(data: hexToData(v.pool_state.raw_hex))
        XCTAssertEqual(ps.activeLanes, v.pool_state.active_lanes)
        XCTAssertEqual(ps.paused, v.pool_state.paused)
        XCTAssertEqual(ps.rootEpochInterval, v.pool_state.root_epoch_interval)
        XCTAssertEqual(ps.pendingAuthorityB58, v.pool_state.pending_authority_b58)
        XCTAssertEqual(ps.authorityEpoch, v.pool_state.authority_epoch)

        // Track 1: PoolGuardian, VaultGuard, SetPaused, UpdatePool, TripSoundnessCanary, & Redaction
        let gd = try decodePoolGuardianAccount(data: hexToData(v.blast_radius.guardian_raw_hex))
        XCTAssertEqual(gd.guardianB58, v.blast_radius.guardian_b58)
        XCTAssertEqual(gd.authorityEpoch, v.blast_radius.guardian_authority_epoch)
        let vg = try decodeVaultGuardAccount(data: hexToData(v.blast_radius.vault_guard_raw_hex))
        XCTAssertEqual(vg.maxOutflow, v.blast_radius.vault_guard_max_outflow)
        XCTAssertEqual(vg.maxSingleTx, v.blast_radius.vault_guard_max_single_tx)
        XCTAssertEqual(
            try decayedVaultGuardUsed(guard: vg, nowSlot: v.blast_radius.vault_guard_eval_slot),
            v.blast_radius.vault_guard_expected_decayed_used
        )
        let vgEval = try evaluateVaultGuardOutflow(
            guard: vg,
            amount: v.blast_radius.vault_guard_eval_amount,
            nowSlot: v.blast_radius.vault_guard_eval_slot
        )
        XCTAssertTrue(vgEval.allowed)
        XCTAssertEqual(vgEval.newUsedOutflow, v.blast_radius.vault_guard_expected_new_used)
        XCTAssertEqual(vgEval.newLastSlot, v.blast_radius.vault_guard_expected_new_slot)
        XCTAssertFalse(try evaluateVaultGuardOutflow(guard: vg, amount: vg.maxSingleTx + 1, nowSlot: v.blast_radius.vault_guard_eval_slot).allowed)
        let vgHighUsed = FfiVaultGuard(
            version: vg.version,
            bump: vg.bump,
            enabled: true,
            poolId: vg.poolId,
            mintB58: vg.mintB58,
            maxOutflow: vg.maxOutflow,
            windowSlots: vg.windowSlots,
            usedOutflow: vg.maxOutflow - vg.maxSingleTx + 1,
            lastSlot: vg.lastSlot,
            maxSingleTx: vg.maxSingleTx
        )
        XCTAssertFalse(try evaluateVaultGuardOutflow(guard: vgHighUsed, amount: vg.maxSingleTx, nowSlot: vg.lastSlot).allowed)
        let vgLag = FfiVaultGuard(
            version: vg.version,
            bump: vg.bump,
            enabled: true,
            poolId: vg.poolId,
            mintB58: vg.mintB58,
            maxOutflow: vg.maxOutflow,
            windowSlots: vg.windowSlots,
            usedOutflow: 0,
            lastSlot: 500,
            maxSingleTx: 0
        )
        let vgLagRes = try evaluateVaultGuardOutflow(guard: vgLag, amount: 10, nowSlot: 490)
        XCTAssertTrue(vgLagRes.allowed)
        XCTAssertEqual(vgLagRes.newUsedOutflow, 10)
        XCTAssertEqual(vgLagRes.newLastSlot, 500)
        let vgDis = FfiVaultGuard(
            version: vg.version,
            bump: vg.bump,
            enabled: false,
            poolId: vg.poolId,
            mintB58: vg.mintB58,
            maxOutflow: vg.maxOutflow,
            windowSlots: vg.windowSlots,
            usedOutflow: vg.usedOutflow,
            lastSlot: vg.lastSlot,
            maxSingleTx: vg.maxSingleTx
        )
        XCTAssertTrue(try evaluateVaultGuardOutflow(guard: vgDis, amount: UInt64.max, nowSlot: vg.lastSlot).allowed)
        let vgBadWin = FfiVaultGuard(
            version: vg.version,
            bump: vg.bump,
            enabled: true,
            poolId: vg.poolId,
            mintB58: vg.mintB58,
            maxOutflow: vg.maxOutflow,
            windowSlots: 3_024_001,
            usedOutflow: vg.usedOutflow,
            lastSlot: vg.lastSlot,
            maxSingleTx: vg.maxSingleTx
        )
        XCTAssertFalse(try evaluateVaultGuardOutflow(guard: vgBadWin, amount: 1, nowSlot: vg.lastSlot + 1000).allowed)
        let setGdIx = try buildUpdatePoolIx(
            programId: pid,
            signer: sess0.pubkeyB58,
            poolId: 0,
            action: .setGuardian(guardian: sess3.pubkeyB58)
        )
        XCTAssertEqual(setGdIx.data.count, 38)
        XCTAssertEqual(setGdIx.data[5], 4)
        XCTAssertEqual(setGdIx.accounts.count, 4)
        XCTAssertEqual(setGdIx.accounts[2].pubkeyB58, try deriveGuardianPda(programId: pid, poolId: 0).address)
        XCTAssertEqual(
            dataToHex(try computeSoundnessCanaryPublicInput(programId: pid, poolId: 0, vkId: 0)),
            v.blast_radius.soundness_canary_public_input_hex
        )
        XCTAssertEqual(recommendedCuLimitTripSoundnessCanary(), 165_000)
        let spIx = try buildSetPausedIx(programId: pid, signer: sess3.pubkeyB58, poolId: 0, pauseLevel: 2, useGuardianPda: true)
        XCTAssertEqual(spIx.accounts.count, 3)
        XCTAssertEqual(spIx.data, Data([7, 0, 0, 0, 0, 2]))
        let updVgIx = try buildUpdatePoolIx(
            programId: pid,
            signer: sess0.pubkeyB58,
            poolId: 0,
            action: .setVaultGuard(
                mint: "So11111111111111111111111111111111111111112",
                maxOutflow: 10_000_000_000,
                windowSlots: 150,
                maxSingleTx: 6_000_000_000,
                enabled: true,
                resetUsed: false
            )
        )
        XCTAssertEqual(updVgIx.accounts.count, 5)
        XCTAssertEqual(updVgIx.accounts[2].pubkeyB58, try deriveVaultGuardPda(programId: pid, poolId: 0, mint: "So11111111111111111111111111111111111111112").address)
        XCTAssertEqual(updVgIx.accounts[3].pubkeyB58, "So11111111111111111111111111111111111111112")
        let canaryIx = try buildTripSoundnessCanaryIx(programId: pid, poolId: 0, vkId: 0, proof192: Data(repeating: 0, count: 192))
        XCTAssertEqual(canaryIx.data.count, 198)
        XCTAssertThrowsError(try deriveSelfMemoKey(nk: Data(repeating: 0, count: 32)))
        XCTAssertThrowsError(try deriveDecoyKey(nk: Data(repeating: 0, count: 32)))
        XCTAssertTrue(String(describing: enc).contains("<REDACTED>"))
        XCTAssertTrue(String(describing: dynM).contains("<REDACTED>"))
        XCTAssertTrue(String(describing: dec!).contains("<REDACTED>"))
        XCTAssertTrue(String(describing: selfEnc).contains("<REDACTED>"))
        XCTAssertTrue(String(describing: selfDyn).contains("<REDACTED>"))
        XCTAssertTrue(String(describing: selfDec!).contains("<REDACTED>"))

        let rhRaw = hexToData(v.root_history.raw_hex)
        XCTAssertEqual(rhRaw.count, v.root_history.account_len)
        let rh = try decodeGlobalRootHistoryAccount(data: rhRaw)
        XCTAssertEqual(rh.poolId, v.root_history.pool_id)
        XCTAssertEqual(rh.bump, v.root_history.bump)
        XCTAssertEqual(rh.slotCursor, v.root_history.slot_cursor)
        XCTAssertEqual(rh.epochCursor, v.root_history.epoch_cursor)
        XCTAssertEqual(rh.slotCount, v.root_history.slot_count)
        XCTAssertEqual(rh.epochCount, v.root_history.epoch_count)
        XCTAssertEqual(rh.latestSlot, v.root_history.latest_slot)
        XCTAssertEqual(rh.stableEpochId, v.root_history.stable_epoch_id)
        XCTAssertEqual(rh.stableSlot, v.root_history.stable_slot)
        XCTAssertEqual(rh.epochInterval, v.root_history.epoch_interval)
        XCTAssertEqual(dataToHex(rh.latestSuperRoot), v.root_history.latest_super_root_hex)
        XCTAssertEqual(dataToHex(rh.stableSuperRoot), v.root_history.stable_super_root_hex)
        XCTAssertEqual(rh.latestLaneCounts[2], v.root_history.lane2_leaf_count)
        XCTAssertEqual(rh.stableLaneCounts[2], v.root_history.lane2_leaf_count)
        XCTAssertEqual(defaultRelayUrl(), "https://gateway.audren.xyz")
        XCTAssertFalse(jupiterCpiExcludedDexes().isEmpty)

        // 5. Native BN254 Groth16 proving via `proveJoinsplitWitnessBytes`
        let zeroHashes = [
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
            "16e195c570f224cc86219527096fa55516cc9ee1b96764dd263db0884983fdaf",
        ]
        func u64Le(_ x: UInt64) -> Data {
            var le = x.littleEndian
            return Data(bytes: &le, count: 8)
        }
        func u64Be32(_ x: UInt64) -> Data {
            var be = x.bigEndian
            return Data(repeating: 0, count: 24) + Data(bytes: &be, count: 8)
        }
        let wsolAsset = hexToData(v.asset_ids.wsol_asset_id_hex)
        var w = Data(capacity: 4611)
        w.append(hexToData(v.groth16.super_root_hex))
        w.append(wsolAsset)
        w.append(Data(repeating: 0, count: 32))
        w.append(u64Le(0))
        w.append(u64Le(0))
        w.append(ctxPriv)
        w.append(1) // omit_nf1 = true

        // Input 0: real note at lane 2, leaf 5
        w.append(alice.spendSk)
        w.append(enc.tweak)
        w.append(wsolAsset)
        w.append(u64Le(v.memo.amount))
        w.append(enc.blinding)
        w.append(0) // is_dummy = false
        var pos = [UInt8](repeating: 0, count: 20)
        pos[0] = 1
        pos[1] = 1
        pos[18] = 2
        w.append(contentsOf: pos)
        for zh in zeroHashes {
            let z = hexToData(zh)
            w.append(z)
            w.append(z)
            w.append(z)
        }

        // Input 1: dummy
        w.append(alice.spendSk)
        w.append(Data(repeating: 0, count: 32))
        w.append(wsolAsset)
        w.append(u64Le(0))
        w.append(u64Be32(0x5555))
        w.append(1) // is_dummy = true
        w.append(Data(repeating: 0, count: 20 + 20 * 3 * 32))

        // Outputs 0, 1, 2
        w.append(hexToData(v.groth16.out0_stealth_owner_hex))
        w.append(wsolAsset)
        w.append(u64Le(1_000_000))
        w.append(u64Be32(0x201))

        w.append(hexToData(v.groth16.out1_stealth_owner_hex))
        w.append(wsolAsset)
        w.append(u64Le(500_000))
        w.append(u64Be32(0x202))

        w.append(Data(repeating: 0, count: 32))
        w.append(wsolAsset)
        w.append(u64Le(0))
        w.append(u64Be32(0x203))
        XCTAssertEqual(w.count, 4611)

        let proved = try proveJoinsplitWitnessBytes(witness4611: w, seed32: Data(repeating: 0x99, count: 32))
        XCTAssertEqual(dataToHex(proved.nf0), v.groth16.nf0_hex)
        XCTAssertEqual(dataToHex(proved.nf1), v.groth16.nf1_hex)
        XCTAssertEqual(dataToHex(proved.cm0), v.groth16.cm0_hex)
        XCTAssertEqual(dataToHex(proved.cm1), v.groth16.cm1_hex)
        XCTAssertEqual(dataToHex(proved.cm2), v.groth16.cm2_hex)
        XCTAssertEqual(dataToHex(proved.publicInputHash), v.groth16.public_input_hash_hex)
        XCTAssertEqual(dataToHex(proved.proof192), v.groth16.proof_192_hex)

        // 6. UniFFI zero-panic & extraWritablePubkeys & strict address/bounds checks
        XCTAssertThrowsError(try decodeAudrenAddress(encoded: " " + alice.address))
        XCTAssertThrowsError(try buildOpenPageIx(programId: pid, payer: sess0.pubkeyB58, pageKind: 4, poolId: 0, laneId: 0, pageSeq: 0))
        XCTAssertThrowsError(try deriveLanePda(programId: pid, poolId: 0, laneId: 16))
        XCTAssertThrowsError(try buildInitRootHistoryIx(programId: pid, authority: sess0.pubkeyB58, poolId: 0, rootEpochInterval: 0, activeLanes: 4))
        let initRhIx = try buildInitRootHistoryIx(programId: pid, authority: sess0.pubkeyB58, poolId: 0, rootEpochInterval: 32, activeLanes: 4)
        XCTAssertEqual(initRhIx.data[0], v.root_history.tag_init_root_history)
        XCTAssertEqual(initRhIx.accounts.count, 8)
        XCTAssertThrowsError(try buildTransactIx(params: FfiTransactParams(
            programId: pid,
            payer: sess0.pubkeyB58,
            poolId: 0,
            vkId: 0,
            rootRingKind: 0,
            rootRingIdx: 0,
            outLaneId: 2,
            outSubSeq: 0,
            outRootSeq: 0,
            outMemoSeq: 0,
            outNfSeq: 0,
            nextSubSeq: nil,
            nextMemoSeq: nil,
            nextNfSeq: nil,
            outputMask: 0,
            assetMode: 1,
            unwrapWsol: false,
            publicMint: nil,
            publicVaultAta: nil,
            publicTokenProg: nil,
            proof192: proved.proof192,
            nf0: proved.nf0,
            nf1: proved.nf1,
            cm0: proved.cm0,
            cm1: proved.cm1,
            cm2: proved.cm2,
            publicAmountOut: 1,
            relayerFeeAmount: 0,
            recipient: sess0.pubkeyB58,
            relayerFeeRecipient: sess0.pubkeyB58,
            memosBytes: Data(),
            transferHookAccounts: []
        )))

        let sdBadLane = FfiSelectiveDisclosureProof(
            poolId: v.selective_disclosure.pool_id,
            laneId: 16,
            leafIndex: v.selective_disclosure.leaf_index,
            stealthOwner: Data(v.selective_disclosure.stealth_owner),
            mint: Data(v.selective_disclosure.mint),
            amount: v.selective_disclosure.amount,
            blinding: Data(v.selective_disclosure.blinding),
            commitment: Data(v.selective_disclosure.commitment)
        )
        XCTAssertFalse(try verifySelectiveDisclosureProof(proof: sdBadLane, onchainSubtreeLeaf: enc.commitment))

        let hPromoted = try computeExecCtxHashFfi(params: FfiExecCtxHashParams(
            programId: pid,
            poolId: 0,
            vkId: 0,
            outLaneId: 1,
            escrowShard: 3,
            changeMask: 0,
            feeOnOutput: false,
            assetIn: Data(repeating: 1, count: 32),
            amountIn: 100,
            relayerFeeAmount: 0,
            relayerFeeRecipient: nil,
            assetOut: Data(repeating: 2, count: 32),
            minAmountOut: 50,
            routerProg: sess0.pubkeyB58,
            routerAccounts: [FfiAccountMeta(pubkeyB58: sess3.pubkeyB58, isSigner: false, isWritable: false)],
            extraWritablePubkeys: [sess3.pubkeyB58],
            outStealthOwner: Data(repeating: 3, count: 32),
            outBlinding: Data(repeating: 4, count: 32),
            dynMemoHead: Data(repeating: 5, count: 34),
            dynMask72: Data(repeating: 6, count: 72),
            routerIxData: Data([1, 2]),
            changeMemos: Data()
        ))
        let hExplicit = try computeExecCtxHashFfi(params: FfiExecCtxHashParams(
            programId: pid,
            poolId: 0,
            vkId: 0,
            outLaneId: 1,
            escrowShard: 3,
            changeMask: 0,
            feeOnOutput: false,
            assetIn: Data(repeating: 1, count: 32),
            amountIn: 100,
            relayerFeeAmount: 0,
            relayerFeeRecipient: nil,
            assetOut: Data(repeating: 2, count: 32),
            minAmountOut: 50,
            routerProg: sess0.pubkeyB58,
            routerAccounts: [FfiAccountMeta(pubkeyB58: sess3.pubkeyB58, isSigner: false, isWritable: true)],
            extraWritablePubkeys: [],
            outStealthOwner: Data(repeating: 3, count: 32),
            outBlinding: Data(repeating: 4, count: 32),
            dynMemoHead: Data(repeating: 5, count: 34),
            dynMask72: Data(repeating: 6, count: 72),
            routerIxData: Data([1, 2]),
            changeMemos: Data()
        ))
        XCTAssertEqual(hPromoted, hExplicit)

        // 7. v1.3.0 Auto-OpenPage custom programId, Token-2022 ATA CU limits, and zero-rent parity
        let plannedDefault = try planAutoOpenPages(
            programId: pid,
            poolId: 0,
            laneId: 0,
            nextLeaf: 86,
            nfCount: 540,
            numOutputs: 1,
            numNfs: 1,
            existingPages: []
        )
        XCTAssertEqual(plannedDefault.count, 2)
        XCTAssertEqual(plannedDefault[0].pageKind, 2)
        XCTAssertEqual(plannedDefault[0].pdaB58, try deriveMemoPda(programId: pid, poolId: 0, laneId: 0, pageSeq: 1).address)
        XCTAssertEqual(plannedDefault[1].pageKind, 3)
        XCTAssertEqual(plannedDefault[1].pdaB58, try deriveNfPagePda(programId: pid, poolId: 0, laneId: 0, pageSeq: 1).address)

        let customPid = sess0.pubkeyB58
        let plannedCustom = try planAutoOpenPages(
            programId: customPid,
            poolId: 0,
            laneId: 0,
            nextLeaf: 86,
            nfCount: 540,
            numOutputs: 1,
            numNfs: 1,
            existingPages: []
        )
        XCTAssertEqual(plannedCustom.count, 2)
        XCTAssertEqual(plannedCustom[0].pdaB58, try deriveMemoPda(programId: customPid, poolId: 0, laneId: 0, pageSeq: 1).address)
        XCTAssertNotEqual(plannedCustom[0].pdaB58, plannedDefault[0].pdaB58)
        let filteredCustom = try planAutoOpenPages(
            programId: customPid,
            poolId: 0,
            laneId: 0,
            nextLeaf: 86,
            nfCount: 540,
            numOutputs: 1,
            numNfs: 1,
            existingPages: [plannedCustom[0]]
        )
        XCTAssertEqual(filteredCustom.count, 1)
        XCTAssertEqual(filteredCustom[0].pdaB58, plannedCustom[1].pdaB58)
        let filteredCustomCoord = try planAutoOpenPages(
            programId: customPid,
            poolId: 0,
            laneId: 0,
            nextLeaf: 86,
            nfCount: 540,
            numOutputs: 1,
            numNfs: 1,
            existingPages: [FfiOpenPageSpec(pageKind: 2, pageSeq: 1, pdaB58: "")]
        )
        XCTAssertEqual(filteredCustomCoord.count, 1)
        XCTAssertEqual(filteredCustomCoord[0].pdaB58, plannedCustom[1].pdaB58)
        XCTAssertThrowsError(try planAutoOpenPages(
            programId: "not-valid-pid!!!",
            poolId: 0,
            laneId: 0,
            nextLeaf: 86,
            nfCount: 0,
            numOutputs: 1,
            numNfs: 0,
            existingPages: []
        ))

        let expectedDepositCu: UInt32 = 307_500 // 140k + 40k + 30k + 2*45k + 7.5k
        let expectedTransactCu: UInt32 = 456_500 // 295k + 40k + 30k + 2*45k + 1.5k
        let expectedExecCu: UInt32 = 792_500 // 285k + 25k + 300k + 40k + 30k + 2*45k + 22.5k
        XCTAssertEqual(recommendedCuLimitOpenPage(openPageCount: 2, bumps: Data([250])), 87_500)
        XCTAssertEqual(
            recommendedCuLimitDeposit(
                hasTransferHook: true,
                openPageCount: 1,
                createAtaCount: 1,
                createToken2022AtaCount: 2,
                bumps: Data([253, 252])
            ),
            expectedDepositCu
        )
        XCTAssertEqual(
            recommendedCuLimitTransact(
                isPublicWithdraw: true,
                hasTransferHook: true,
                outputMask: 0b001,
                openPageCount: 1,
                createAtaCount: 1,
                createToken2022AtaCount: 2,
                bumps: Data([254])
            ),
            expectedTransactCu
        )
        XCTAssertEqual(
            recommendedCuLimitExecViaEscrow(
                routerCuLimit: 300_000,
                hasToken2022Leg: true,
                openPageCount: 1,
                createAtaCount: 1,
                createToken2022AtaCount: 2,
                bumps: Data([240, 255])
            ),
            expectedExecCu
        )
        XCTAssertEqual(
            recommendedCuLimitExecViaEscrow(
                routerCuLimit: 1_300_000,
                hasToken2022Leg: true,
                openPageCount: 2,
                createAtaCount: 1,
                createToken2022AtaCount: 2,
                bumps: Data([0, 0])
            ),
            1_400_000
        )

        XCTAssertEqual(deterministicNoteRentFeeFfi(poolNoteRentFeeCap: 10_000_000, subRent: 0, srRent: 0, memoRent: 0), 3)
        XCTAssertEqual(deterministicNoteRentFeeFfi(poolNoteRentFeeCap: 2, subRent: 0, srRent: 0, memoRent: 0), 2)
        XCTAssertEqual(deterministicNoteRentFeeFfi(poolNoteRentFeeCap: 0, subRent: 0, srRent: 0, memoRent: 0), 0)

        // 8. v1.5.0 Protocol-neutral exports, ctx_hash vectors, wallet planners & Token-2022 helpers
        XCTAssertEqual(defaultDevnetRelayUrl(), "https://devnet-gateway.audren.xyz")
        let sub1Fvk = try exportSubaccountFullViewingKey(seed: aliceSeed, accountIndex: 1)
        XCTAssertEqual(dataToHex(sub1Fvk.nk), v.alice_sub1.nk_hex)
        XCTAssertEqual(try encodeAudrenAddress(spendPk: alice.spendPk, viewPk: alice.viewPk), alice.address)

        let p2 = try poseidonHash(inputs: [Data(repeating: 0, count: 32), Data(repeating: 0, count: 32)])
        XCTAssertEqual(p2.count, 32)
        XCTAssertThrowsError(try poseidonHash(inputs: [Data(repeating: 0, count: 32)]))

        let dynGeneric = try prepareDynamicNoteMemo(
            recipientViewPk: hexToData(v.bob.view_pk_hex),
            ephSecret: hexToData(v.memo.dyn_eph_secret_hex)
        )
        XCTAssertEqual(dynGeneric.dynHead34, dynM.dynHead34)
        XCTAssertEqual(dynGeneric.dynMask72, dynM.dynMask72)

        let ctxWsol = try computeTransactCtxHashFfi(params: FfiTransactCtxHashParams(
            programId: pid,
            poolId: 0,
            vkId: 0,
            outLaneId: 2,
            outputMask: 0,
            assetMode: 1,
            unwrapWsol: true,
            recipient: sess0.pubkeyB58,
            relayerFeeRecipient: sess3.pubkeyB58,
            publicAssetId: wsolAsset,
            publicAmountOut: 1_000_000_000,
            relayerFeeAmount: 5_000_000,
            memosBytes: Data()
        ))
        XCTAssertEqual(dataToHex(ctxWsol), v.ctx_hashes.transact_wsol_unwrap_ctx_hash_hex)

        let usdcAsset = hexToData(v.asset_ids.usdc_asset_id_hex)
        let ctxExecVec = try computeExecCtxHashFfi(params: FfiExecCtxHashParams(
            programId: pid,
            poolId: 0,
            vkId: 0,
            outLaneId: 1,
            escrowShard: 3,
            changeMask: 0b01,
            feeOnOutput: true,
            assetIn: usdcAsset,
            amountIn: 50_000_000,
            relayerFeeAmount: 2_000_000,
            relayerFeeRecipient: sess3.pubkeyB58,
            assetOut: wsolAsset,
            minAmountOut: 400_000_000,
            routerProg: sess0.pubkeyB58,
            routerAccounts: [FfiAccountMeta(pubkeyB58: sess3.pubkeyB58, isSigner: false, isWritable: true)],
            extraWritablePubkeys: [],
            outStealthOwner: enc.stealthOwner,
            outBlinding: enc.blinding,
            dynMemoHead: dynM.dynHead34,
            dynMask72: dynM.dynMask72,
            routerIxData: Data([1, 2, 3, 4]),
            changeMemos: enc.memo106,
            refundLeftover: true,
            zeroOutput: false,
            nativeSolIn: false,
            nativeSolOut: true,
            separateHookAccounts: true,
            hookAccounts: [FfiAccountMeta(pubkeyB58: sess0.pubkeyB58, isSigner: false, isWritable: false)]
        ))
        XCTAssertEqual(ctxExecVec.count, 32)

        let snap = try selectRootSnapshotForNotes(
            rootHistoryData: rhRaw,
            expectedPoolId: v.root_history.pool_id,
            notes: [FfiNoteCoord(laneId: 2, leafIndex: 0)]
        )
        XCTAssertEqual(snap.ringKind, 1)

        // Wallet planner + multi-note spend with consolidationFeePerTx
        let mintHex = v.memo.mint_hex
        let z32 = String(repeating: "00", count: 32)
        let z14 = String(repeating: "00", count: 14)
        let nfA = "01" + String(repeating: "00", count: 31)
        let nfB = "02" + String(repeating: "00", count: 31)
        let nfC = "03" + String(repeating: "00", count: 31)
        let lane0Json = """
        {"finalized_subroots":[],"frontier_sub_seq":0,"frontier_leaves":["\(nfA)","\(nfB)","\(nfC)"],"next_memo_leaf":3,"next_nf_index":0}
        """
        let emptyLaneJson = """
        {"finalized_subroots":[],"frontier_sub_seq":0,"frontier_leaves":[],"next_memo_leaf":0,"next_nf_index":0}
        """
        let lanesJson = ([lane0Json] + Array(repeating: emptyLaneJson, count: 15)).joined(separator: ",")
        let storeJson = """
        {"pool_id":0,"birthday_slot":0,"lanes":[\(lanesJson)],"notes":[
          {"pool_id":0,"lane_id":0,"leaf_index":0,"global_leaf_index":0,"mint":"\(mintHex)","amount":300,"tweak":"\(z32)","blinding":"\(z32)","stealth_owner":"\(z32)","commitment":"\(nfA)","nullifier":"\(nfA)","payment_id":"\(z14)","is_dynamic":false,"spent":false},
          {"pool_id":0,"lane_id":0,"leaf_index":1,"global_leaf_index":1,"mint":"\(mintHex)","amount":200,"tweak":"\(z32)","blinding":"\(z32)","stealth_owner":"\(z32)","commitment":"\(nfB)","nullifier":"\(nfB)","payment_id":"\(z14)","is_dynamic":false,"spent":false},
          {"pool_id":0,"lane_id":0,"leaf_index":2,"global_leaf_index":2,"mint":"\(mintHex)","amount":100,"tweak":"\(z32)","blinding":"\(z32)","stealth_owner":"\(z32)","commitment":"\(nfC)","nullifier":"\(nfC)","payment_id":"\(z14)","is_dynamic":false,"spent":false}
        ]}
        """
        let wsolMintB58 = "So11111111111111111111111111111111111111112"
        let sel = try selectInputNotesFfi(storeJson: storeJson, mintB58: wsolMintB58, requiredAmount: 500, strategy: .privacyConsolidate, stableLaneCounts: nil)
        XCTAssertEqual(sel?.count, 2)
        let pairs = try planConsolidationPairsFfi(storeJson: storeJson, mintB58: wsolMintB58, maxPairs: 4, stableLaneCounts: nil)
        XCTAssertEqual(pairs.count, 1)
        let plan = try planMultiNoteSpendFfi(storeJson: storeJson, mintB58: wsolMintB58, requiredAmount: 550, strategy: .privacyConsolidate, stableLaneCounts: nil, maxBatchPairs: 4, consolidationFeePerTx: 10)
        if case let .needsConsolidation(mergePairs, roundsNeeded, _, totalAvailable) = plan {
            XCTAssertEqual(mergePairs.count, 1)
            XCTAssertEqual(roundsNeeded, 1)
            XCTAssertEqual(totalAvailable, 600)
        } else {
            XCTFail("Expected .needsConsolidation, got \(plan)")
        }

        // Token-2022 helpers & v1.5.0 ExecViaEscrow + Deposit + full-exit Transact builders
        XCTAssertNil(parseToken2022TransferHookFfi(mintData: Data(repeating: 0, count: 82)))
        XCTAssertFalse(inspectToken2022UnsafeSelfPayFfi(mintData: Data(repeating: 0, count: 82)))
        XCTAssertEqual(computeExecRouterInputAmountFfi(grossAmountIn: 1000, mintData: nil, currentEpoch: 0), 1000)
        let extraPda = try deriveExtraAccountMetaListPdaFfi(mint: wsolMintB58, hookProgramId: sess0.pubkeyB58)
        XCTAssertFalse(extraPda.address.isEmpty)

        let depIx = try buildDepositIx(params: FfiDepositParams(
            programId: pid,
            depositor: sess0.pubkeyB58,
            poolId: 0,
            mint: wsolMintB58,
            sourceAccount: sess0.pubkeyB58,
            vaultAta: sess3.pubkeyB58,
            tokenProg: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
            laneId: 0,
            subPageSeq: 0,
            rootPageSeq: 0,
            memoPageSeq: 0,
            nextSubSeq: nil,
            nextMemoSeq: nil,
            nativeSol: true,
            feeFromAmount: false,
            amount: 1_000_000,
            stealthOwner: enc.stealthOwner,
            blinding: enc.blinding,
            memo106: enc.memo106,
            transferHookAccounts: []
        ))
        XCTAssertEqual(depIx.data[0], 3)

        let execIx = try buildExecViaEscrowIx(params: FfiExecViaEscrowParams(
            programId: pid,
            payer: sess0.pubkeyB58,
            poolId: 0,
            vkId: 0,
            rootRingKind: 1,
            rootRingIdx: 0,
            outLaneId: 0,
            outSubSeq: 0,
            outRootSeq: 0,
            outMemoSeq: 0,
            outNfSeq: 0,
            nextSubSeq: nil,
            nextMemoSeq: nil,
            nextNfSeq: nil,
            escrowShard: 0,
            changeMask: 0,
            feeOnOutput: false,
            inLeg: [wsolMintB58, sess3.pubkeyB58, sess0.pubkeyB58, "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"],
            outLeg: [wsolMintB58, sess3.pubkeyB58, sess0.pubkeyB58, "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"],
            relayerFeeAmount: 0,
            relayerFeeRecipient: nil,
            proof192: proved.proof192,
            nf0: proved.nf0,
            nf1: proved.nf1,
            cm0: proved.cm0,
            cm1: proved.cm1,
            cm2: proved.cm2,
            amountIn: 1000,
            minAmountOut: 0,
            outStealthOwner: Data(repeating: 0, count: 32),
            outBlinding: Data(repeating: 0, count: 32),
            dynMemoHead: dynM.dynHead34,
            dynMask72: dynM.dynMask72,
            routerProg: sess0.pubkeyB58,
            routerIxData: Data([0x01]),
            routerAccounts: [FfiAccountMeta(pubkeyB58: sess3.pubkeyB58, isSigner: false, isWritable: true)],
            extraWritablePubkeys: [],
            changeMemos: Data(),
            refundLeftover: false,
            zeroOutput: true,
            nativeSolIn: false,
            nativeSolOut: false,
            separateHookAccounts: false,
            hookAccounts: []
        ))
        XCTAssertEqual(execIx.data[0], 6)
        XCTAssertFalse(execIx.accounts[2].isWritable) // zeroOutput && changeMask == 0 && !refundLeftover => read-only roots

        // Mode 3: Live ZK Proof of Holdings (`audren-balance-proof/v1`) conformance
        let bp = v.balance_proof
        let bpChallenge = hexToData(bp.challenge_hex)
        let bpCtx = try computeBalanceProofCtxHash(
            programId: pid,
            poolId: 0,
            vkId: 0,
            mint: bp.proof.mint,
            minThreshold: bp.min_threshold,
            subThreshold: bp.min_threshold,
            subIndex: 0,
            subCount: 1,
            verifierDomain: bp.verifier_domain,
            challenge: bpChallenge,
            expiresAtUnix: bp.expires_at_unix
        )
        XCTAssertEqual(dataToHex(bpCtx), bp.ctx_hash_hex)

        let bpProofJsonData = try JSONEncoder().encode(bp.proof)
        let bpProofJson = String(data: bpProofJsonData, encoding: .utf8)!
        let bpExp = FfiBalanceProofExpectation(
            programId: pid,
            poolId: 0,
            mint: bp.proof.mint,
            minThreshold: bp.min_threshold,
            verifierDomain: bp.verifier_domain,
            challenge: bpChallenge,
            nowUnix: 1_900_000_000,
            requireExpiry: true,
            maxSubProofs: 8
        )
        let bpSummary = try verifyThresholdBalanceProofCryptoFfi(proofJson: bpProofJson, expected: bpExp)
        XCTAssertEqual(bpSummary.provenThreshold, bp.min_threshold)
        XCTAssertEqual(bpSummary.subProofCount, 1)
        XCTAssertEqual(bpSummary.uniqueNullifiers.count, 2)

        let bpRpc = try balanceProofRpcAccountsFfi(proofJson: bpProofJson)
        XCTAssertEqual(bpRpc.rootsPda, v.pdas.roots.address)
        XCTAssertEqual(bpRpc.nullifierPdas.count, 2)

        let rhRawData = hexToData(v.root_history.raw_hex)
        let rhLatestSlot = v.root_history.latest_slot
        let bpLive = try verifyThresholdBalanceProofOnChainFfi(
            proofJson: bpProofJson,
            expected: bpExp,
            rootHistoryAccountData: rhRawData,
            nullifierAccountExists: [false, false],
            maxRootAgeSlots: nil
        )
        XCTAssertEqual(bpLive.provenThreshold, bp.min_threshold)

        // Convenience wrapper without verifiedAtSlot MUST fail closed when maxRootAgeSlots is set
        XCTAssertThrowsError(
            try verifyThresholdBalanceProofOnChainFfi(
                proofJson: bpProofJson,
                expected: bpExp,
                rootHistoryAccountData: rhRawData,
                nullifierAccountExists: [false, false],
                maxRootAgeSlots: 0
            )
        )

        // Explicit verifiedAtSlot succeeds with maxRootAgeSlots; nil or 0 fails closed even with GlobalRootHistory
        let bpLiveAtSlot = try verifyThresholdBalanceProofOnChainWithCheckpointsFfi(
            proofJson: bpProofJson,
            expected: bpExp,
            rootHistoryAccountData: rhRawData,
            checkpointAccounts: [],
            nullifierAccountExists: [false, false],
            verifiedAtSlot: rhLatestSlot,
            maxRootAgeSlots: 0
        )
        XCTAssertEqual(bpLiveAtSlot.summary.provenThreshold, bp.min_threshold)
        XCTAssertThrowsError(
            try verifyThresholdBalanceProofOnChainWithCheckpointsFfi(
                proofJson: bpProofJson,
                expected: bpExp,
                rootHistoryAccountData: rhRawData,
                checkpointAccounts: [],
                nullifierAccountExists: [false, false],
                verifiedAtSlot: nil,
                maxRootAgeSlots: 0
            )
        )
        XCTAssertThrowsError(
            try verifyThresholdBalanceProofOnChainWithCheckpointsFfi(
                proofJson: bpProofJson,
                expected: bpExp,
                rootHistoryAccountData: rhRawData,
                checkpointAccounts: [],
                nullifierAccountExists: [false, false],
                verifiedAtSlot: 0,
                maxRootAgeSlots: 0
            )
        )

        // Spent nullifier MUST fail live verification
        XCTAssertThrowsError(
            try verifyThresholdBalanceProofOnChainFfi(
                proofJson: bpProofJson,
                expected: bpExp,
                rootHistoryAccountData: rhRawData,
                nullifierAccountExists: [true, false],
                maxRootAgeSlots: nil
            )
        )

        // Base64url HTTP header roundtrip
        let bpDecodedJson = try decodeBalanceProofHeaderFfi(header: bp.header_b64url)
        let bpReencoded = try encodeBalanceProofHeaderFfi(proofJson: bpDecodedJson)
        XCTAssertEqual(bpReencoded, bp.header_b64url)

        // Direct 192 B Groth16 verification against vk_id=0 without PK
        XCTAssertTrue(try verifyGroth16Proof192Ffi(
            proof192: hexToData(v.groth16.proof_192_hex),
            publicInputHash: hexToData(v.groth16.public_input_hash_hex)
        ))

        // Native 1-call Mode 3 proving from CompactWalletStore + stateless Gateway challenge
        let gwChal = try deriveGatewayHoldingsChallengeFfi(
            verifierDomain: "gateway.audren.xyz",
            mintB58: wsolMintB58,
            bucketIndex: 42
        )
        XCTAssertEqual(gwChal.count, 32)
        let lane2AliceJson = """
        {"finalized_subroots":[],"frontier_sub_seq":0,"frontier_leaves":["\(z32)","\(z32)","\(z32)","\(z32)","\(z32)","\(v.memo.commitment_hex)"],"next_memo_leaf":6,"next_nf_index":0}
        """
        let aliceLanesJson = ([emptyLaneJson, emptyLaneJson, lane2AliceJson] + Array(repeating: emptyLaneJson, count: 13)).joined(separator: ",")
        let globalLeaf2_5: UInt64 = (2 << 36) | 5
        let aliceStoreJson = """
        {"pool_id":0,"birthday_slot":0,"lanes":[\(aliceLanesJson)],"notes":[
          {"pool_id":0,"lane_id":2,"leaf_index":5,"global_leaf_index":\(globalLeaf2_5),"mint":"\(mintHex)","amount":\(v.memo.amount),"tweak":"\(dataToHex(enc.tweak))","blinding":"\(dataToHex(enc.blinding))","stealth_owner":"\(dataToHex(enc.stealthOwner))","commitment":"\(v.memo.commitment_hex)","nullifier":"\(v.groth16.nf0_hex)","payment_id":"\(v.memo.payment_id_hex)","is_dynamic":false,"spent":false}
        ]}
        """
        let nativeThreshold = v.memo.amount / 2
        let nativeParams = FfiProveHoldingsParams(
            spendSk: alice.spendSk,
            storeJson: aliceStoreJson,
            rootHistoryAccountData: rhRawData,
            mint: wsolMintB58,
            minThreshold: nativeThreshold,
            verifierDomain: "gateway.audren.xyz",
            challenge: gwChal,
            expiresAtUnix: 2_000_000_000
        )
        let paramsDesc = String(describing: nativeParams)
        XCTAssertTrue(paramsDesc.contains("spendSk=<REDACTED>"))
        XCTAssertTrue(paramsDesc.contains("storeJson=<REDACTED>"))
        XCTAssertFalse(paramsDesc.contains(v.memo.commitment_hex))
        let nativeProofJson = try proveThresholdBalanceFromStoreFfi(params: nativeParams)
        let nativeExp = FfiBalanceProofExpectation(
            programId: pid,
            mint: wsolMintB58,
            minThreshold: nativeThreshold,
            verifierDomain: "gateway.audren.xyz",
            challenge: gwChal,
            nowUnix: 1_900_000_000,
            requireExpiry: true
        )
        let nativeVerified = try verifyThresholdBalanceProofOnChainFfi(
            proofJson: nativeProofJson,
            expected: nativeExp,
            rootHistoryAccountData: rhRawData,
            nullifierAccountExists: [false, false],
            maxRootAgeSlots: nil
        )
        XCTAssertEqual(nativeVerified.provenThreshold, nativeThreshold)
        XCTAssertEqual(nativeVerified.subProofCount, 1)

        let nativeVerifiedAtSlot = try verifyThresholdBalanceProofOnChainWithCheckpointsFfi(
            proofJson: nativeProofJson,
            expected: nativeExp,
            rootHistoryAccountData: rhRawData,
            checkpointAccounts: [],
            nullifierAccountExists: [false, false],
            verifiedAtSlot: rhLatestSlot,
            maxRootAgeSlots: 0
        )
        XCTAssertEqual(nativeVerifiedAtSlot.summary.provenThreshold, nativeThreshold)
        XCTAssertEqual(nativeVerifiedAtSlot.summary.subProofCount, 1)

        // Default nowUnix = nil enforces wall-clock expiry fail-closed (expired proof MUST reject)
        let expiredProofJson = try proveThresholdBalanceFromStoreFfi(params: FfiProveHoldingsParams(
            spendSk: alice.spendSk,
            storeJson: aliceStoreJson,
            rootHistoryAccountData: rhRawData,
            mint: wsolMintB58,
            minThreshold: nativeThreshold,
            verifierDomain: "gateway.audren.xyz",
            challenge: gwChal,
            expiresAtUnix: 1
        ))
        XCTAssertThrowsError(
            try verifyThresholdBalanceProofCryptoFfi(
                proofJson: expiredProofJson,
                expected: FfiBalanceProofExpectation(
                    programId: pid,
                    mint: wsolMintB58,
                    minThreshold: nativeThreshold,
                    verifierDomain: "gateway.audren.xyz",
                    challenge: gwChal
                )
            )
        )

        // v1.7.0 RootCheckpoint PDA, decoder, ArchiveRoot, separate rent_payer + dynamic_memo Deposit,
        // prepareDynamicDepositForRecipientFfi redaction, and checkpoint-only Mode 3 verification!
        let cpv = v.root_checkpoint
        XCTAssertEqual(recommendedCuLimitArchiveRootFfi(), cpv.cu_limit_archive_root)
        let cpSuperRoot = hexToData(cpv.super_root_hex)
        let cpPda = try deriveRootCheckpointPda(programId: pid, poolId: cpv.pool_id, superRoot: cpSuperRoot)
        XCTAssertEqual(cpPda.address, cpv.pda.address)
        XCTAssertEqual(cpPda.bump, cpv.pda.bump)
        let cpRaw = hexToData(cpv.raw_hex)
        let cpDec = try decodeRootCheckpoint(data: cpRaw)
        XCTAssertEqual(cpDec.poolId, cpv.pool_id)
        XCTAssertEqual(cpDec.rootSlot, cpv.root_slot)
        XCTAssertEqual(cpDec.archivedSlot, cpv.archived_slot)
        let archIx = try buildArchiveRootIx(
            programId: pid,
            payer: v.defi_session_0.pubkey_b58,
            poolId: cpv.pool_id,
            ringKind: cpv.ring_kind,
            ringIdx: 0,
            expectedSuperRoot: cpSuperRoot
        )
        XCTAssertEqual(dataToHex(archIx.data), cpv.archive_root_ix_hex)
        XCTAssertFalse(archIx.accounts[1].isWritable)
        let dynDep = try prepareDynamicDepositForRecipientFfi(
            recipientAddress: cpv.dynamic_deposit_recipient_address,
            ephSecret32: hexToData(cpv.dynamic_deposit_eph_secret_hex)
        )
        XCTAssertEqual(dataToHex(dynDep.stealthOwner), cpv.dynamic_deposit_stealth_owner_hex)
        XCTAssertEqual(dataToHex(dynDep.blinding), cpv.dynamic_deposit_blinding_hex)
        XCTAssertEqual(dataToHex(dynDep.dynamicMemoInput106), cpv.dynamic_deposit_memo_input_106_hex)
        XCTAssertTrue(String(describing: dynDep).contains("<REDACTED>"))
        let vaPda = try deriveVaultAuthPda(programId: pid, poolId: 0)
        let depSepDyn = try buildDepositIx(params: FfiDepositParams(
            programId: pid,
            depositor: v.defi_session_0.pubkey_b58,
            poolId: 0,
            mint: v.asset_ids.usdc_mint_b58,
            sourceAccount: v.defi_session_3.pubkey_b58,
            vaultAta: vaPda.address,
            tokenProg: "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
            laneId: 2,
            subPageSeq: 1,
            rootPageSeq: 0,
            memoPageSeq: 3,
            nextSubSeq: nil,
            nextMemoSeq: nil,
            nativeSol: false,
            feeFromAmount: false,
            amount: 1_000_000,
            stealthOwner: dynDep.stealthOwner,
            blinding: dynDep.blinding,
            memo106: dynDep.dynamicMemoInput106,
            transferHookAccounts: [],
            rentPayer: v.defi_session_3.pubkey_b58,
            dynamicMemo: true
        ))
        XCTAssertEqual(dataToHex(depSepDyn.data), cpv.deposit_sep_dyn_ix_hex)
        XCTAssertFalse(depSepDyn.accounts[0].isWritable)
        XCTAssertTrue(depSepDyn.accounts[0].isSigner)
        let bpJsonData = try JSONEncoder().encode(v.balance_proof.proof)
        let bpJsonStr = String(data: bpJsonData, encoding: .utf8)!
        let bpRpcAccs = try balanceProofRpcAccountsFfi(proofJson: bpJsonStr)
        XCTAssertEqual(bpRpcAccs.checkpointPdas, [cpPda.address])
        let cpVerified = try verifyThresholdBalanceProofOnChainWithCheckpointsFfi(
            proofJson: bpJsonStr,
            expected: FfiBalanceProofExpectation(
                programId: pid,
                mint: wsolMintB58,
                minThreshold: v.balance_proof.min_threshold,
                verifierDomain: v.balance_proof.verifier_domain,
                challenge: hexToData(v.balance_proof.challenge_hex),
                nowUnix: 1_900_000_000,
                requireExpiry: true
            ),
            rootHistoryAccountData: nil,
            checkpointAccounts: [cpRaw],
            nullifierAccountExists: [false, false],
            verifiedAtSlot: cpv.archived_slot,
            maxRootAgeSlots: 100
        )
        XCTAssertEqual(cpVerified.roots[0].source, .checkpoint)
        XCTAssertEqual(cpVerified.roots[0].archivedSlot, cpv.archived_slot)

        // v1.7.0 CompactWalletStore lifecycle, Mode 1, offline witness, JoinSplit from store,
        // HRW decoys, excludeNullifiers, multi-asset portfolio verification, and <REDACTED> checks
        let storeSummary = try compactStoreSummaryFfi(storeJson: aliceStoreJson)
        XCTAssertEqual(storeSummary.lanes.count, 16)
        XCTAssertEqual(storeSummary.notes.count, 1)
        XCTAssertEqual(storeSummary.balances.first(where: { $0.mint == wsolMintB58 })?.amount, v.memo.amount)

        let sdProof = try compactStoreExportSelectiveDisclosureProofFfi(
            storeJson: aliceStoreJson,
            laneId: 2,
            leafIndex: 5
        )
        XCTAssertEqual(sdProof.amount, v.memo.amount)
        XCTAssertEqual(dataToHex(sdProof.commitment), v.memo.commitment_hex)

        let witBatch = try compactStoreBuildWitnessesFromRootHistoryFfi(
            storeJson: aliceStoreJson,
            noteCoords: [FfiNoteCoord(laneId: 2, leafIndex: 5)],
            rootHistoryAccountData: rhRawData
        )
        XCTAssertEqual(witBatch.paths.count, 1)
        XCTAssertEqual(witBatch.paths[0].positions.count, 20)
        XCTAssertEqual(witBatch.superRoot.count, 32)

        let prunedJson = try compactStorePruneSealedBeforeRootHistoryFfi(
            storeJson: aliceStoreJson,
            rootHistoryAccountData: rhRawData
        )
        XCTAssertEqual(try compactStoreSummaryFfi(storeJson: prunedJson).notes.count, 1)

        let laneIng = try compactStoreIngestLanePagesFfi(
            storeJson: aliceStoreJson,
            fvk: fvk,
            laneId: 2,
            subtreePages: [],
            memoPages: [],
            nfPages: []
        )
        XCTAssertEqual(laneIng.discoveredCount, 0)
        XCTAssertTrue(String(describing: laneIng).contains("storeJson=<REDACTED>"))
        let subIngJson = try compactStoreIngestSubrootPagesFfi(
            storeJson: laneIng.storeJson,
            laneId: 2,
            subrootPages: []
        )
        let nfIng = try compactStoreIngestNullifierPagesFfi(
            storeJson: subIngJson,
            laneId: 2,
            nfPages: []
        )
        XCTAssertEqual(nfIng.newlySpentCount, 0)
        XCTAssertTrue(String(describing: nfIng).contains("storeJson=<REDACTED>"))

        let outSpec = FfiJoinSplitOutputSpec(
            stealthOwner: enc.stealthOwner,
            mint: wsolMintB58,
            amount: v.memo.amount,
            blinding: enc.blinding
        )
        XCTAssertTrue(String(describing: outSpec).contains("blinding=<REDACTED>"))
        let jsParams = FfiProveJoinSplitFromStoreParams(
            spendSk: alice.spendSk,
            storeJson: aliceStoreJson,
            rootHistoryAccountData: rhRawData,
            inputNotes: [FfiNoteCoord(laneId: 2, leafIndex: 5)],
            outputs: [outSpec],
            publicAssetMint: nil,
            publicAmountOut: 0,
            relayerFeeAmount: 0,
            ctxHash: Data(repeating: 0x11, count: 32),
            omitNf1: true,
            seed32: Data(repeating: 0x44, count: 32)
        )
        let jsParamsDesc = String(describing: jsParams)
        XCTAssertTrue(jsParamsDesc.contains("spendSk=<REDACTED>"))
        XCTAssertTrue(jsParamsDesc.contains("storeJson=<REDACTED>"))
        XCTAssertTrue(jsParamsDesc.contains("seed32=<REDACTED>"))
        let jsRes = try compactStoreProveJoinsplitFfi(params: jsParams)
        XCTAssertTrue(try verifyGroth16Proof192Ffi(
            proof192: jsRes.proof.proof192,
            publicInputHash: jsRes.proof.publicInputHash
        ))

        let nf0Bytes = hexToData(v.groth16.nf0_hex)
        XCTAssertNil(try planThresholdBalanceProofFfi(
            storeJson: aliceStoreJson,
            mintB58: wsolMintB58,
            minThreshold: nativeThreshold,
            maxSubProofs: 8,
            stableLaneCounts: nil,
            excludeNullifiers: [nf0Bytes]
        ))

        let hrwDecoys = try selectHrwSealedDecoysFfi(
            decoyKey: alice.nk,
            scope: Data("memo".utf8),
            epochBucket: 1,
            sealedByLane: [
                FfiLaneSealedCount(laneId: 0, sealedCount: 8),
                FfiLaneSealedCount(laneId: 2, sealedCount: 8)
            ],
            alreadySelected: [FfiLanePageCoord(laneId: 2, pageSeq: 1)],
            targetSealed: 4
        )
        XCTAssertEqual(hrwDecoys.count, 3)
        XCTAssertFalse(hrwDecoys.contains(FfiLanePageCoord(laneId: 2, pageSeq: 1)))

        let portAccs = try portfolioBalanceProofRpcAccountsFfi(proofJsons: [nativeProofJson])
        XCTAssertEqual(portAccs.rootsPda, v.pdas.roots.address)
        XCTAssertEqual(portAccs.checkpointPdas.count, 1)
        let portExp = FfiPortfolioHoldingsExpectation(
            programId: pid,
            poolId: 0,
            claims: [FfiPortfolioHoldingsClaim(mint: wsolMintB58, minThreshold: nativeThreshold)],
            verifierDomain: "gateway.audren.xyz",
            challenge: gwChal,
            nowUnix: 1_900_000_000,
            requireExpiry: true
        )
        let portRes = try verifyPortfolioHoldingsOnChainFfi(
            proofJsons: [nativeProofJson],
            expected: portExp,
            rootHistoryAccountData: rhRawData,
            checkpointAccounts: [],
            nullifierAccountExists: Array(repeating: false, count: portAccs.nullifierPdas.count),
            verifiedAtSlot: rhLatestSlot,
            maxRootAgeSlots: 0
        )
        XCTAssertEqual(portRes.claims.count, 1)
        XCTAssertEqual(portRes.claims[0].summary.provenThreshold, nativeThreshold)
        // Fail-closed maxRootAgeSlots when verifiedAtSlot is nil or 0 (even when rootHistoryAccountData is supplied)
        XCTAssertThrowsError(
            try verifyPortfolioHoldingsOnChainFfi(
                proofJsons: [nativeProofJson],
                expected: portExp,
                rootHistoryAccountData: rhRawData,
                checkpointAccounts: [],
                nullifierAccountExists: Array(repeating: false, count: portAccs.nullifierPdas.count),
                verifiedAtSlot: nil,
                maxRootAgeSlots: 0
            )
        )
        XCTAssertThrowsError(
            try verifyPortfolioHoldingsOnChainFfi(
                proofJsons: [nativeProofJson],
                expected: portExp,
                rootHistoryAccountData: rhRawData,
                checkpointAccounts: [],
                nullifierAccountExists: Array(repeating: false, count: portAccs.nullifierPdas.count),
                verifiedAtSlot: 0,
                maxRootAgeSlots: 0
            )
        )
        // Fail-closed maxRootAgeSlots when both rootHistoryAccountData & verifiedAtSlot are nil
        XCTAssertThrowsError(
            try verifyPortfolioHoldingsOnChainFfi(
                proofJsons: [bpJsonStr],
                expected: FfiPortfolioHoldingsExpectation(
                    programId: pid,
                    poolId: 0,
                    claims: [FfiPortfolioHoldingsClaim(mint: wsolMintB58, minThreshold: v.balance_proof.min_threshold)],
                    verifierDomain: v.balance_proof.verifier_domain,
                    challenge: hexToData(v.balance_proof.challenge_hex),
                    nowUnix: 1_900_000_000,
                    requireExpiry: true
                ),
                rootHistoryAccountData: nil,
                checkpointAccounts: [cpRaw],
                nullifierAccountExists: [false, false],
                verifiedAtSlot: nil,
                maxRootAgeSlots: 100
            )
        )

        // Payment URI & aud1... address validation cross-SDK conformance
        XCTAssertTrue(isValidAudrenAddress(encoded: v.payment_uri.address))
        XCTAssertTrue(isValidAudrenAddress(encoded: v.payment_uri.address.uppercased()))
        XCTAssertFalse(isValidAudrenAddress(encoded: "not-an-aud1-address"))
        let builtUri = try buildAudrenPaymentUri(params: FfiPaymentUriParams(
            address: v.payment_uri.address,
            mint: v.payment_uri.mint_b58,
            amount: v.payment_uri.amount,
            paymentId: v.payment_uri.payment_id_display,
            paymentIdBytes: nil,
            label: v.payment_uri.label
        ))
        XCTAssertEqual(builtUri, v.payment_uri.canonical_uri)
        let parsedUri = try parseAudrenPaymentUri(uri: builtUri)
        XCTAssertEqual(parsedUri.address, v.payment_uri.address)
        XCTAssertEqual(parsedUri.mint, v.payment_uri.mint_b58)
        XCTAssertEqual(parsedUri.amount, v.payment_uri.amount)
        XCTAssertEqual(parsedUri.paymentIdBytes.map(dataToHex), v.payment_uri.payment_id_hex)
        XCTAssertEqual(parsedUri.paymentIdDisplay, v.payment_uri.payment_id_display)
        XCTAssertEqual(parsedUri.label, v.payment_uri.label)

        let builtEdgeUri = try buildAudrenPaymentUri(params: FfiPaymentUriParams(
            address: v.payment_uri.address,
            mint: nil,
            amount: nil,
            paymentId: nil,
            paymentIdBytes: hexToData(v.payment_uri.edge_0x_payment_id_hex),
            label: nil
        ))
        XCTAssertEqual(builtEdgeUri, v.payment_uri.edge_0x_uri)
        let parsedEdgeUri = try parseAudrenPaymentUri(uri: builtEdgeUri)
        XCTAssertEqual(parsedEdgeUri.paymentIdBytes.map(dataToHex), v.payment_uri.edge_0x_payment_id_hex)
        XCTAssertEqual(parsedEdgeUri.paymentIdDisplay, v.payment_uri.edge_0x_payment_id_display)
        XCTAssertThrowsError(try parseAudrenPaymentUri(uri: "https://audren.xyz/demo/?to=\(v.payment_uri.address)"))

        // Portable Bearer Note Capability (`audren-bearer/v1`, `audb1...`) cross-SDK conformance
        let bv = v.bearer
        let bSecret = try deriveBearerSeedFfi(masterSeed: hexToData(bv.master_seed_hex), bearerIndex: bv.bearer_index)
        XCTAssertEqual(dataToHex(bSecret), bv.secret_hex)
        let bKeys = try deriveBearerKeysFfi(secret: bSecret)
        XCTAssertEqual(dataToHex(bKeys.spendSk), bv.keys.spend_sk_hex)
        XCTAssertEqual(dataToHex(bKeys.spendPk), bv.keys.spend_pk_hex)
        XCTAssertEqual(dataToHex(bKeys.nk), bv.keys.nk_hex)
        XCTAssertEqual(bKeys.address, bv.keys.address)

        let bPrep = try prepareBearerNoteFfi(
            secret: bSecret,
            rand32: hexToData(bv.rand_32_hex),
            amount: bv.amount,
            mintBytes: hexToData(bv.mint_hex),
            paymentId: hexToData(bv.payment_id_hex)
        )
        XCTAssertEqual(dataToHex(bPrep.stealthOwner), bv.stealth_owner_hex)
        XCTAssertEqual(dataToHex(bPrep.tweak), bv.tweak_hex)
        XCTAssertEqual(dataToHex(bPrep.blinding), bv.blinding_hex)
        XCTAssertEqual(dataToHex(bPrep.commitment), bv.commitment_hex)
        XCTAssertEqual(dataToHex(bPrep.memo106), bv.memo_106_hex)

        let bDynPrep = try prepareDynamicBearerDepositFfi(
            secret: bSecret,
            rand32: hexToData(bv.dyn_rand_32_hex)
        )
        XCTAssertEqual(dataToHex(bDynPrep.stealthOwner), bv.dyn_stealth_owner_hex)
        XCTAssertEqual(dataToHex(bDynPrep.tweak), bv.dyn_tweak_hex)
        XCTAssertEqual(dataToHex(bDynPrep.blinding), bv.dyn_blinding_hex)
        XCTAssertEqual(dataToHex(bDynPrep.dynMemoHead34), bv.dyn_memo_head_34_hex)
        XCTAssertEqual(dataToHex(bDynPrep.dynMask72), bv.dyn_mask_72_hex)
        XCTAssertEqual(dataToHex(bDynPrep.dynamicMemoInput106), bv.dynamic_memo_input_106_hex)

        let encParams = FfiEncodeBearerNoteParams(
            network: .mainnet,
            poolId: bv.pool_id,
            laneId: bv.lane_id,
            leafIndex: bv.leaf_index,
            secret: bSecret
        )
        let bToken = try encodeBearerNoteFfi(params: encParams)
        XCTAssertEqual(bToken, bv.token)
        XCTAssertEqual(try buildBearerClaimUriFfi(token: bToken, baseUrl: nil), bv.claim_uri)
        XCTAssertEqual(try buildBearerClaimUriFfi(token: bToken, baseUrl: "https://claim.example.org/v1"), bv.web_claim_uri)
        XCTAssertTrue(isValidBearerNoteFfi(input: bv.token))
        XCTAssertTrue(isValidBearerNoteFfi(input: bv.claim_uri))
        XCTAssertTrue(isValidBearerNoteFfi(input: bv.web_claim_uri))
        for bad in bv.invalid_tokens {
            XCTAssertFalse(isValidBearerNoteFfi(input: bad))
            XCTAssertThrowsError(try decodeBearerNoteFfi(input: bad))
        }

        let bDecoded = try decodeBearerNoteFfi(input: bv.web_claim_uri)
        XCTAssertEqual(bDecoded.token, bv.token)
        XCTAssertEqual(bDecoded.network, .mainnet)
        XCTAssertEqual(bDecoded.poolId, bv.pool_id)
        XCTAssertEqual(bDecoded.laneId, bv.lane_id)
        XCTAssertEqual(bDecoded.leafIndex, bv.leaf_index)
        XCTAssertEqual(bDecoded.secret, bSecret)

        let strictPages = try planBearerInspectPagesFfi(input: bToken, programId: pid, strictPrivacy: true, activeLanesHint: 4)
        XCTAssertEqual(strictPages.addresses, bv.strict_page_addresses)
        XCTAssertEqual(strictPages.targetSubtreeIndex, bv.strict_target_subtree_index)
        XCTAssertEqual(strictPages.targetMemoIndex, bv.strict_target_memo_index)
        let fastPages = try planBearerInspectPagesFfi(input: bToken, programId: pid, strictPrivacy: false, activeLanesHint: 4)
        XCTAssertEqual(fastPages.addresses, bv.fast_page_addresses)

        // Synthetic SubtreePage + MemoPage offline PQ inspection & sender recovery
        let subSeq = bv.leaf_index / 256
        let subSlot = Int(bv.leaf_index % 256)
        let memoSeq = bv.leaf_index / 96
        let memoSlot = Int(bv.leaf_index % 96)

        var subPage = Data(count: 8_256)
        subPage.replaceSubrange(0..<8, with: Data("AUD1SB01".utf8))
        subPage[8] = bv.lane_id
        var subCountLe = UInt16(subSlot + 1).littleEndian
        subPage.replaceSubrange(10..<12, with: Data(bytes: &subCountLe, count: 2))
        var poolIdLe = bv.pool_id.littleEndian
        subPage.replaceSubrange(12..<16, with: Data(bytes: &poolIdLe, count: 4))
        var subSeqLe = subSeq.littleEndian
        subPage.replaceSubrange(16..<24, with: Data(bytes: &subSeqLe, count: 8))
        subPage.replaceSubrange((64 + subSlot * 32)..<(64 + (subSlot + 1) * 32), with: bPrep.commitment)

        var memoPage = Data(count: 10_240)
        memoPage.replaceSubrange(0..<8, with: Data("AUD1MM01".utf8))
        memoPage[8] = bv.lane_id
        var memoCountLe = UInt16(memoSlot + 1).littleEndian
        memoPage.replaceSubrange(10..<12, with: Data(bytes: &memoCountLe, count: 2))
        memoPage.replaceSubrange(12..<16, with: Data(bytes: &poolIdLe, count: 4))
        var memoSeqLe = memoSeq.littleEndian
        memoPage.replaceSubrange(16..<24, with: Data(bytes: &memoSeqLe, count: 8))
        memoPage.replaceSubrange((64 + memoSlot * 2)..<(64 + memoSlot * 2 + 2), with: bPrep.memo106[0..<2])
        memoPage.replaceSubrange((256 + memoSlot * 32)..<(256 + (memoSlot + 1) * 32), with: bPrep.memo106[2..<34])
        memoPage.replaceSubrange((3328 + memoSlot * 72)..<(3328 + (memoSlot + 1) * 72), with: bPrep.memo106[34..<106])

        let bInspected = try verifyBearerNoteFromAccountsFfi(
            input: bToken,
            subtreePageData: subPage,
            memoPageData: memoPage,
            nullifierAccountExists: false,
            programId: pid
        )
        XCTAssertEqual(bInspected.status, .unclaimed)
        XCTAssertEqual(bInspected.amount, bv.amount)
        XCTAssertEqual(bInspected.mintB58, bv.mint_b58)
        XCTAssertEqual(bInspected.paymentIdDisplay, bv.payment_id_display)
        XCTAssertEqual(dataToHex(bInspected.nullifier), bv.nullifier_hex)
        XCTAssertEqual(bInspected.nullifierPda, bv.nullifier_pda)

        let bSpent = try verifyBearerNoteFromAccountsFfi(
            input: bToken,
            subtreePageData: subPage,
            memoPageData: memoPage,
            nullifierAccountExists: true,
            programId: pid
        )
        XCTAssertEqual(bSpent.status, .spent)

        let strictNfs = try planBearerInspectNullifiersFfi(
            input: bToken,
            nullifier: bInspected.nullifier,
            programId: pid,
            strictPrivacy: true,
            decoyCount: nil
        )
        XCTAssertEqual(strictNfs.addresses, bv.strict_nullifier_addresses)
        XCTAssertEqual(strictNfs.targetNullifierIndex, bv.strict_target_nullifier_index)
        let fastNfs = try planBearerInspectNullifiersFfi(
            input: bToken,
            nullifier: bInspected.nullifier,
            programId: pid,
            strictPrivacy: false,
            decoyCount: nil
        )
        XCTAssertEqual(fastNfs.addresses, bv.fast_nullifier_addresses)

        let recovered = try scanPagesForBearerSecretFfi(
            secret: bSecret,
            poolId: bv.pool_id,
            laneId: bv.lane_id,
            subtreePageData: subPage,
            memoPageData: memoPage
        )
        XCTAssertEqual(recovered?.leafIndex, bv.leaf_index)
        XCTAssertEqual(recovered.map { dataToHex($0.nullifier) }, bv.nullifier_hex)

        // Secret redaction on all 5 new secret-bearing bearer structs
        for desc in [
            String(describing: encParams),
            String(reflecting: encParams),
            String(describing: bDecoded),
            String(reflecting: bDecoded),
            String(describing: bPrep),
            String(reflecting: bPrep),
            String(describing: bDynPrep),
            String(reflecting: bDynPrep),
            String(describing: bInspected),
            String(reflecting: bInspected),
        ] {
            XCTAssertTrue(desc.contains("<REDACTED>"), "expected <REDACTED> in \(desc)")
            XCTAssertFalse(desc.contains(bv.secret_hex))
            XCTAssertFalse(desc.contains(bv.token))
        }
    }
}
