import Foundation
import XCTest
@testable import AudrenSDK

private struct LayoutConstantsVector: Decodable {
    let protocol_version: UInt8
    let forest_height: Int
    let total_peaks: Int
    let total_public_inputs: Int
    let max_bundles: UInt64
    let xwing_pk_len: Int
    let xwing_ct_len: Int
    let tags: [UInt8]
    let cu_limits: [UInt32]
}

private struct KeyVector: Decodable {
    let seed_hex: String
    let spend_sk_hex: String
    let spend_pk_hex: String
    let nk_hex: String
    let xwing_pk_hex: String
    let kem_key_hash_hex: String
    let self_memo_key_hex: String
    let decoy_key_hex: String
    let short_address: String
    let full_address: String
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
    let page_seq: UInt64
    let shard_id: UInt8
    let nullifier_hex: String
    let kem_key_hash_hex: String
    let checkpoint_a_global_hex: String
    let checkpoint_sha256_root_hex: String
    let checkpoint_seed_hash_hex: String
    let pool: PdaEntry
    let vault_auth: PdaEntry
    let tree: PdaEntry
    let rent_vault: PdaEntry
    let roots: PdaEntry
    let bundle: PdaEntry
    let sibling: PdaEntry
    let subroot: PdaEntry
    let memo: PdaEntry
    let kem: PdaEntry
    let kem_key_registry: PdaEntry
    let nf_page: PdaEntry
    let nullifier: PdaEntry
    let escrow: PdaEntry
    let unwrap: PdaEntry
    let guardian: PdaEntry
    let vault_guard_wsol: PdaEntry
    let root_checkpoint: PdaEntry
}

private struct Poseidon2Vectors: Decodable {
    let perm_0_1_2_hex: [String]
    let hash3_1_2_3_hex: String
    let asset_id_wsol_hex: String
    let stealth_owner_hex: String
    let note_commitment_hex: String
    let deposit_user_pre_hex: String
    let deposit_bundle_hex: String
    let transact_eff_blinding_hex: String
    let transact_bundle_hex: String
    let exec_pre_hex: String
    let exec_bundle_hex: String
    let real_nullifier_hex: String
}

private struct XWingMemoVectors: Decodable {
    let kem_eseed_hex: String
    let kem_ct_hex: String
    let kem_ss_hex: String
    let kem_id_hex: String
    let xwing_memo_entry_hex: String
    let xwing_stealth_owner_hex: String
    let xwing_tweak_hex: String
    let xwing_blinding_hex: String
    let self_memo_entry_hex: String
    let self_stealth_owner_hex: String
    let self_tweak_hex: String
    let self_blinding_hex: String
    let refund_blinding_input_hex: String
    let refund_blinding_hex: String
    let refund_mask_72_input_hex: String
    let refund_mask_72_hex: String
    let payment_uri: String
    let uri_apostrophe_built: String
    let uri_plus_literal_payment_id_hex: String
    let uri_plus_encoded_payment_id_hex: String
    let uri_space_encoded_payment_id_hex: String
    let uri_bom_payment_id_formatted: String
    let uri_c1_payment_id_formatted: String
    let uri_invalid_cases: [String]
}

private struct ForestVectors: Decodable {
    let inserted_leaves_hex: [String]
    let digits: [UInt8]
    let a_global_hex: String
    let proof_for_leaf_1_peak_height: UInt8
    let proof_for_leaf_1_peak_slot: UInt8
}

private struct ContextAndInstructionVectors: Decodable {
    let transact_private_ctx_hex: String
    let transact_public_ctx_hex: String
    let exec_ctx_hex: String
    let canary_ctx_hex: String
    let open_page_memo_data_hex: String
    let archive_root_data_hex: String
    let memo_meta_encoded_hex: String
}

private struct BearerVectors: Decodable {
    let secret_hex: String
    let derived_seed_hex: String
    let short_address: String
    let full_address: String
    let encoded_note: String
    let claim_uri: String
    let inspect_bundle_pages_count: Int
    let inspect_sibling_pages_count: Int
    let inspect_nullifiers_count: Int
    let inspect_bundle_pages: [String]
    let inspect_sibling_pages: [String]
    let inspect_nullifiers: [String]
    let hrw_decoys_memo_8_of_64: [UInt64]
}

private struct Mode1AndMode3Vectors: Decodable {
    let mode1_receipt_json: String
    let mode3_verifier_domain: String
    let mode3_challenge_hex: String
    let mode3_ctx_hash_hex: String
    let mode3_header: String
}

private struct Groth16AbiVectors: Decodable {
    let wasm_abi_version: UInt32
    let pk_bytes: Int
    let pk_sha256: String
    let upk_bytes: Int
    let upk_sha256: String
    let witness_bytes_len: Int
    let prove_output_len: Int
    let prove_seed_hex: String
    let witness_hex: String
    let proof_192_hex: String
    let nf0_hex: String
    let nf1_hex: String
    let cm0_hex: String
    let cm1_hex: String
    let cm2_hex: String
    let b_inner_hex: String
}

private struct ConformanceVectorsV2: Decodable {
    let schema: String
    let protocol_version: UInt8
    let program_id: String
    let curve: String
    let layout_constants: LayoutConstantsVector
    let alice: KeyVector
    let bob: KeyVector
    let alice_defi_session_0: DefiSessionVector
    let pdas: PdaVectors
    let poseidon2: Poseidon2Vectors
    let xwing_memos: XWingMemoVectors
    let forest: ForestVectors
    let context_and_instructions: ContextAndInstructionVectors
    let bearer: BearerVectors
    let modes_1_and_3: Mode1AndMode3Vectors
    let groth16_abi: Groth16AbiVectors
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

private func u64Be32(_ x: UInt64) -> Data {
    var be = x.bigEndian
    return Data(repeating: 0, count: 24) + Data(bytes: &be, count: 8)
}

private func loadVectors() throws -> ConformanceVectorsV2 {
    let testFile = URL(fileURLWithPath: #filePath)
    let repoRoot = testFile
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
    let url = repoRoot.appendingPathComponent("spec/test-vectors.json")
    return try JSONDecoder().decode(ConformanceVectorsV2.self, from: Data(contentsOf: url))
}

final class ConformanceTests: XCTestCase {
    private let wsolMintB58 = "So11111111111111111111111111111111111111112"
    private let wsolMintBytes = Data([
        6, 155, 136, 87, 254, 171, 129, 132, 251, 104, 127, 99, 70, 24, 192, 53,
        218, 196, 57, 220, 26, 235, 59, 85, 152, 160, 240, 0, 0, 0, 0, 1,
    ])

    func testAudrenV2ConformanceVectors() throws {
        let v = try loadVectors()
        let pid = v.program_id

        XCTAssertEqual(v.schema, "audren-test-vectors/v2")
        XCTAssertEqual(v.curve, "BLS12-381")
        XCTAssertEqual(protocolVersion(), v.protocol_version)
        XCTAssertEqual(canonicalProgramId(), pid)
        XCTAssertEqual(defaultGatewayUrl(), "https://gateway.audren.xyz")
        XCTAssertEqual(defaultDevnetGatewayUrl(), "https://devnet-gateway.audren.xyz")
        XCTAssertFalse(jupiterCpiExcludedDexes().isEmpty)

        // 1. Keys, Subaccounts, FVK, Dual Bech32m Addresses (aud1 / audpq1), DeFi Sessions
        let aliceSeed = hexToData(v.alice.seed_hex)
        let bobSeed = hexToData(v.bob.seed_hex)
        let alice = try deriveKeysFromSeed(seed: aliceSeed)
        let bob = try deriveKeysFromSeed(seed: bobSeed)

        XCTAssertEqual(dataToHex(alice.spendSk), v.alice.spend_sk_hex)
        XCTAssertEqual(dataToHex(alice.spendPk), v.alice.spend_pk_hex)
        XCTAssertEqual(dataToHex(alice.nk), v.alice.nk_hex)
        XCTAssertEqual(dataToHex(alice.xwingPk), v.alice.xwing_pk_hex)
        XCTAssertEqual(dataToHex(alice.kemKeyHash), v.alice.kem_key_hash_hex)
        XCTAssertEqual(alice.shortAddress, v.alice.short_address)
        XCTAssertEqual(alice.fullAddress, v.alice.full_address)
        XCTAssertEqual(dataToHex(try deriveSelfMemoKey(nk: alice.nk)), v.alice.self_memo_key_hex)
        XCTAssertEqual(dataToHex(try deriveDecoyKey(nk: alice.nk)), v.alice.decoy_key_hex)

        XCTAssertEqual(bob.shortAddress, v.bob.short_address)
        XCTAssertEqual(bob.fullAddress, v.bob.full_address)
        XCTAssertTrue(isValidAudrenAddress(encoded: alice.shortAddress))
        XCTAssertTrue(isValidAudrenAddress(encoded: alice.fullAddress))
        XCTAssertFalse(isValidAudrenAddress(encoded: " " + alice.shortAddress))

        let decShort = try decodeAudrenAddress(encoded: bob.shortAddress)
        XCTAssertEqual(dataToHex(decShort.spendPk), v.bob.spend_pk_hex)
        XCTAssertEqual(dataToHex(decShort.kemKeyHash), v.bob.kem_key_hash_hex)
        XCTAssertEqual(try encodeAudrenAddress(spendPk: bob.spendPk, kemKeyHash: bob.kemKeyHash), bob.shortAddress)

        let decFull = try decodeAudrenFullAddress(encoded: bob.fullAddress)
        XCTAssertEqual(dataToHex(decFull.spendPk), v.bob.spend_pk_hex)
        XCTAssertEqual(dataToHex(decFull.xwingPk), v.bob.xwing_pk_hex)
        XCTAssertEqual(dataToHex(decFull.kemKeyHash), v.bob.kem_key_hash_hex)
        XCTAssertEqual(try encodeAudrenFullAddress(spendPk: bob.spendPk, xwingPk: bob.xwingPk), bob.fullAddress)

        let sub1 = try deriveSubaccountKeys(masterSeed: aliceSeed, index: 1)
        let sub1Fvk = try exportSubaccountFullViewingKey(masterSeed: aliceSeed, index: 1)
        XCTAssertEqual(sub1.nk, sub1Fvk.nk)
        XCTAssertNotEqual(sub1.shortAddress, alice.shortAddress)

        let aliceFvk = try exportFullViewingKey(seed: aliceSeed)
        let bobFvk = try exportFullViewingKey(seed: bobSeed)
        XCTAssertEqual(aliceFvk.nk, alice.nk)

        let sess0 = try deriveDefiSessionKeypair(
            seed: aliceSeed,
            protocolTag: "kamino",
            sessionNonce: UInt64(v.alice_defi_session_0.session_index)
        )
        XCTAssertEqual(dataToHex(sess0.secretKey), v.alice_defi_session_0.secret_seed_hex)
        XCTAssertEqual(sess0.pubkeyB58, v.alice_defi_session_0.pubkey_b58)

        // Secret-redacted descriptions
        for desc in [
            String(describing: alice),
            String(reflecting: alice),
            String(describing: aliceFvk),
            String(reflecting: aliceFvk),
            String(describing: sess0),
            String(reflecting: sess0),
        ] {
            XCTAssertTrue(desc.contains("<REDACTED>"))
        }
        XCTAssertFalse(String(reflecting: alice).contains(v.alice.spend_sk_hex))
        XCTAssertFalse(String(reflecting: aliceFvk).contains(v.alice.nk_hex))
        XCTAssertFalse(String(reflecting: sess0).contains(v.alice_defi_session_0.secret_seed_hex))

        // 2. All 18 Canonical `audren_pq1_*` PDAs
        let p = v.pdas
        let nf = hexToData(p.nullifier_hex)
        let kemHash = hexToData(p.kem_key_hash_hex)
        let cpAGlobal = hexToData(p.checkpoint_a_global_hex)
        let cpSha = hexToData(p.checkpoint_sha256_root_hex)

        let checkPda: (FfiPdaResult, PdaEntry) -> Void = { actual, expected in
            XCTAssertEqual(actual.address, expected.address)
            XCTAssertEqual(actual.bump, expected.bump)
        }
        checkPda(try derivePoolPda(programId: pid, poolId: p.pool_id), p.pool)
        checkPda(try deriveVaultAuthPda(programId: pid, poolId: p.pool_id), p.vault_auth)
        checkPda(try deriveTreePda(programId: pid, poolId: p.pool_id), p.tree)
        checkPda(try deriveRentVaultPda(programId: pid, poolId: p.pool_id), p.rent_vault)
        checkPda(try deriveRootsPda(programId: pid, poolId: p.pool_id), p.roots)
        checkPda(try deriveBundlePda(programId: pid, poolId: p.pool_id, pageSeq: p.page_seq), p.bundle)
        checkPda(try deriveSiblingPda(programId: pid, poolId: p.pool_id, pageSeq: p.page_seq), p.sibling)
        checkPda(try deriveSubrootPda(programId: pid, poolId: p.pool_id, pageSeq: p.page_seq), p.subroot)
        checkPda(try deriveMemoPda(programId: pid, poolId: p.pool_id, pageSeq: p.page_seq), p.memo)
        checkPda(try deriveKemPda(programId: pid, poolId: p.pool_id, pageSeq: p.page_seq), p.kem)
        checkPda(try deriveKemKeyRegistryPda(programId: pid, kemKeyHash: kemHash), p.kem_key_registry)
        checkPda(try deriveNfPagePda(programId: pid, poolId: p.pool_id, pageSeq: p.page_seq), p.nf_page)
        checkPda(try deriveNullifierPda(programId: pid, poolId: p.pool_id, nullifier: nf), p.nullifier)
        checkPda(try deriveEscrowPda(programId: pid, poolId: p.pool_id, shardId: p.shard_id), p.escrow)
        checkPda(try deriveUnwrapPda(programId: pid, poolId: p.pool_id, nf0: nf), p.unwrap)
        checkPda(try deriveGuardianPda(programId: pid, poolId: p.pool_id), p.guardian)
        checkPda(try deriveVaultGuardPda(programId: pid, poolId: p.pool_id, mint: wsolMintB58), p.vault_guard_wsol)
        checkPda(
            try deriveRootCheckpointPda(
                programId: pid,
                poolId: p.pool_id,
                vkId: 0,
                aGlobal48: cpAGlobal,
                sha256Root32: cpSha
            ),
            p.root_checkpoint
        )

        // 3. Poseidon2(t=3) BLS12-381 & Asset ID
        let perm012 = try poseidon2PermT3Ffi(a: u64Be32(0), b: u64Be32(1), c: u64Be32(2))
        XCTAssertEqual(perm012.map(dataToHex), v.poseidon2.perm_0_1_2_hex)
        XCTAssertEqual(
            dataToHex(try poseidon2Hash3Ffi(a: u64Be32(1), b: u64Be32(2), c: u64Be32(3))),
            v.poseidon2.hash3_1_2_3_hex
        )
        XCTAssertEqual(dataToHex(try deriveAssetIdBytes(mintBytes: wsolMintBytes)), v.poseidon2.asset_id_wsol_hex)

        // 4. CFRG X-Wing KEM, Recipient Memos, Self Memos, Constant-Shape Self Padding & Payment URI
        let eseed = hexToData(v.xwing_memos.kem_eseed_hex)
        let kemEnc = try xwingEncapsulateDerandFfi(xwingPk: bob.xwingPk, eseed: eseed)
        XCTAssertEqual(dataToHex(kemEnc.ciphertext), v.xwing_memos.kem_ct_hex)
        XCTAssertEqual(dataToHex(kemEnc.sharedSecret), v.xwing_memos.kem_ss_hex)
        XCTAssertEqual(dataToHex(kemEnc.kemId), v.xwing_memos.kem_id_hex)
        XCTAssertEqual(dataToHex(try computeKemIdFfi(ciphertext: kemEnc.ciphertext)), v.xwing_memos.kem_id_hex)
        XCTAssertEqual(
            dataToHex(try xwingDecapsulateFfi(xwingSeed: bob.xwingSeed, ciphertext: kemEnc.ciphertext)),
            v.xwing_memos.kem_ss_hex
        )
        XCTAssertTrue(String(describing: kemEnc).contains("<REDACTED>"))

        let xwMemo = try encryptNoteMemoDerandFfi(
            recipientFullAddress: bob.fullAddress,
            amount: 2_500_000,
            mint: wsolMintB58,
            paymentId: "INV-2026-V2",
            eseed: eseed
        )
        XCTAssertEqual(dataToHex(xwMemo.memoEntry), v.xwing_memos.xwing_memo_entry_hex)
        XCTAssertEqual(dataToHex(xwMemo.stealthOwner), v.xwing_memos.xwing_stealth_owner_hex)
        XCTAssertEqual(dataToHex(xwMemo.tweak), v.xwing_memos.xwing_tweak_hex)
        XCTAssertEqual(dataToHex(xwMemo.blinding), v.xwing_memos.xwing_blinding_hex)
        XCTAssertTrue(String(describing: xwMemo).contains("<REDACTED>"))

        let decXw = try tryDecryptMemoEntryFfi(
            fvk: bobFvk,
            memoEntry: xwMemo.memoEntry,
            kemCt: xwMemo.kemCt,
            isDynamic: false,
            isRefund: false
        )
        XCTAssertNotNil(decXw)
        XCTAssertEqual(decXw?.amount, 2_500_000)
        XCTAssertEqual(decXw?.mint, wsolMintBytes)
        XCTAssertTrue(String(describing: decXw!).contains("<REDACTED>"))

        let decSelfVec = try tryDecryptMemoEntryFfi(
            fvk: aliceFvk,
            memoEntry: hexToData(v.xwing_memos.self_memo_entry_hex),
            kemCt: nil,
            isDynamic: false,
            isRefund: false
        )
        XCTAssertNotNil(decSelfVec)
        XCTAssertEqual(decSelfVec?.amount, 750_000)
        XCTAssertEqual(dataToHex(decSelfVec!.stealthOwner), v.xwing_memos.self_stealth_owner_hex)
        XCTAssertEqual(dataToHex(decSelfVec!.tweak), v.xwing_memos.self_tweak_hex)
        XCTAssertEqual(dataToHex(decSelfVec!.blinding), v.xwing_memos.self_blinding_hex)

        // Constant-shape X-Wing padded self change (seed-recoverable via sender's X-Wing key)
        let padChange = try encryptSelfChangeWithXwingPaddingFfi(
            senderFullAddress: alice.fullAddress,
            amount: 333_000,
            mint: wsolMintB58,
            paymentId: nil
        )
        let decPadChange = try tryDecryptMemoEntryFfi(
            fvk: aliceFvk,
            memoEntry: padChange.memoEntry,
            kemCt: padChange.kemCt,
            isDynamic: false,
            isRefund: false
        )
        XCTAssertEqual(decPadChange?.amount, 333_000)

        let builtUri = try buildAudrenPaymentUri(params: FfiPaymentUriParams(
            address: bob.shortAddress,
            amount: 1_500_000,
            mint: wsolMintB58,
            memo: "INV-2026-V2"
        ))
        XCTAssertEqual(builtUri, v.xwing_memos.payment_uri)
        let parsedUri = try parseAudrenPaymentUri(uri: builtUri)
        XCTAssertEqual(parsedUri.address, bob.shortAddress)
        XCTAssertEqual(parsedUri.amount, 1_500_000)

        let parsedPlusLit = try parseAudrenPaymentUri(uri: "audren:\(bob.shortAddress)?memo=INV+42")
        let parsedPlusEnc = try parseAudrenPaymentUri(uri: "audren:\(bob.shortAddress)?memo=INV%2B42")
        let parsedSpaceEnc = try parseAudrenPaymentUri(uri: "audren:\(bob.shortAddress)?memo=INV%2042")
        XCTAssertEqual(parsedPlusLit.memo, "INV+42")
        XCTAssertEqual(parsedPlusEnc.memo, "INV+42")
        XCTAssertEqual(parsedSpaceEnc.memo, "INV 42")
        XCTAssertEqual(dataToHex(parsedPlusLit.paymentId!), v.xwing_memos.uri_plus_literal_payment_id_hex)
        XCTAssertEqual(dataToHex(parsedPlusEnc.paymentId!), v.xwing_memos.uri_plus_encoded_payment_id_hex)
        XCTAssertEqual(dataToHex(parsedSpaceEnc.paymentId!), v.xwing_memos.uri_space_encoded_payment_id_hex)
        let uriApos = try buildAudrenPaymentUri(params: FfiPaymentUriParams(
            address: bob.shortAddress,
            amount: nil,
            mint: nil,
            memo: "INV'26"
        ))
        XCTAssertEqual(uriApos, v.xwing_memos.uri_apostrophe_built)
        XCTAssertThrowsError(try parseAudrenPaymentUri(uri: "audren:\(bob.shortAddress)?memo=INV#frag"))
        let parsedMixed = try parseAudrenPaymentUri(uri: "AuDrEn:\(bob.shortAddress)?amount=1")
        XCTAssertEqual(parsedMixed.amount, 1)
        XCTAssertThrowsError(try parseAudrenPaymentUri(uri: bob.shortAddress))
        XCTAssertThrowsError(try parseAudrenPaymentUri(uri: "audren://\(bob.shortAddress)"))
        XCTAssertThrowsError(try parseAudrenPaymentUri(uri: "audren:\(bob.shortAddress)?"))
        XCTAssertThrowsError(try parseAudrenPaymentUri(uri: "audren:\(bob.shortAddress)?amount=1&"))
        XCTAssertThrowsError(try parseAudrenPaymentUri(uri: "audren:\(bob.shortAddress)?amount=+5"))
        XCTAssertThrowsError(try parseAudrenPaymentUri(uri: "audren:\(bob.shortAddress)?amount=001"))
        for badUri in v.xwing_memos.uri_invalid_cases {
            XCTAssertThrowsError(try parseAudrenPaymentUri(uri: badUri))
        }
        XCTAssertThrowsError(try buildAudrenPaymentUri(params: FfiPaymentUriParams(
            address: bob.shortAddress,
            amount: nil,
            mint: " \(wsolMintB58) ",
            memo: nil
        )))
        XCTAssertEqual(
            dataToHex(try deriveRefundBlindingFfi(outBlinding: hexToData(v.xwing_memos.refund_blinding_input_hex))),
            v.xwing_memos.refund_blinding_hex
        )
        XCTAssertEqual(
            dataToHex(try deriveRefundMask72Ffi(dynMask72: hexToData(v.xwing_memos.refund_mask_72_input_hex))),
            v.xwing_memos.refund_mask_72_hex
        )

        // 5. Context Hashes & Instruction Wire Parity
        let wsolAsset = hexToData(v.poseidon2.asset_id_wsol_hex)
        var memos2 = xwMemo.memoEntry
        memos2.append(hexToData(v.xwing_memos.self_memo_entry_hex))

        let txPrivCtx = try computeTransactCtxHashFfi(params: FfiTransactCtxHashParams(
            programId: pid,
            poolId: 0,
            vkId: 0,
            outputMask: 0b011,
            kemMask: 0b001,
            assetMode: 0,
            unwrapWsol: false,
            recipientKey: Data(repeating: 0, count: 32),
            relayerFeeKey: Data(repeating: 0, count: 32),
            publicAssetId: Data(repeating: 0, count: 32),
            publicAmountOut: 0,
            relayerFeeAmount: 0,
            memosBytes: memos2
        ))
        XCTAssertEqual(dataToHex(txPrivCtx), v.context_and_instructions.transact_private_ctx_hex)

        let txPubCtx = try computeTransactCtxHashFfi(params: FfiTransactCtxHashParams(
            programId: pid,
            poolId: 0,
            vkId: 0,
            outputMask: 0,
            kemMask: 0,
            assetMode: 1,
            unwrapWsol: true,
            recipientKey: Data(repeating: 0x77, count: 32),
            relayerFeeKey: Data(repeating: 0x88, count: 32),
            publicAssetId: wsolAsset,
            publicAmountOut: 900_000,
            relayerFeeAmount: 10_000,
            memosBytes: Data()
        ))
        XCTAssertEqual(dataToHex(txPubCtx), v.context_and_instructions.transact_public_ctx_hex)

        let execOutBlind = Data(repeating: 0x42, count: 32)
        let execRfdBlind = try deriveRefundBlindingFfi(outBlinding: execOutBlind)
        let routerProgB58 = try derivePoolPda(programId: pid, poolId: 0).address // valid base58 for negative checks
        _ = routerProgB58
        let canaryCtx = try computeSoundnessCanaryCtxFfi(programId: pid, poolId: 0, vkId: 0)
        XCTAssertEqual(dataToHex(canaryCtx), v.context_and_instructions.canary_ctx_hex)

        let openIx = try buildOpenPageIx(
            programId: pid,
            payer: sess0.pubkeyB58,
            pageKind: 3,
            poolId: 0,
            pageSeq: 1,
            maxPayerDeficit: 50_000
        )
        XCTAssertEqual(dataToHex(openIx.data), v.context_and_instructions.open_page_memo_data_hex)

        let archiveIx = try buildArchiveRootIx(
            programId: pid,
            payer: sess0.pubkeyB58,
            poolId: 0,
            vkId: 0,
            ringKind: 1,
            ringIdx: 0,
            expectedAGlobal: cpAGlobal,
            expectedSha256Root: cpSha
        )
        XCTAssertEqual(dataToHex(archiveIx.data), v.context_and_instructions.archive_root_data_hex)

        // Timelock, RotateVK & RegisterKemKey builders
        let regKemIx = try buildRegisterKemKeyIx(programId: pid, payer: sess0.pubkeyB58, xwingPk: bob.xwingPk)
        XCTAssertEqual(regKemIx.data.count, 1 + 1216)
        XCTAssertEqual(regKemIx.data[0], 0x13)
        let rotVkIx = try buildUpdatePoolRotateVkIx(programId: pid, authority: sess0.pubkeyB58, poolId: 0, newVkId: 1)
        XCTAssertEqual(rotVkIx.data[0], 0x17)
        XCTAssertEqual(rotVkIx.data[5], 9)
        XCTAssertEqual(try recommendedCuLimitFfi(kind: "rotate_vk"), 600_000)
        XCTAssertEqual(try recommendedCuLimitFfi(kind: "archive_root"), 35_000)
        XCTAssertThrowsError(try recommendedCuLimitFfi(kind: "unknown_kind"))

        // 6. Portable Bearer Notes with PQ-Symmetric Memos (audren-bearer/v2)
        let bSecret = hexToData(v.bearer.secret_hex)
        XCTAssertEqual(dataToHex(try deriveBearerSeedFfi(masterSeed: bSecret, bearerIndex: 0)), v.bearer.derived_seed_hex)
        let bKeys = try deriveBearerKeysFfi(secret: bSecret)
        XCTAssertEqual(bKeys.shortAddress, v.bearer.short_address)
        XCTAssertEqual(bKeys.fullAddress, v.bearer.full_address)

        let bEncoded = try encodeBearerNoteFfi(params: FfiEncodeBearerNoteParams(
            secret: bSecret,
            poolId: 0,
            bundleIndex: 1,
            memoIndex: 2,
            network: "mainnet"
        ))
        XCTAssertEqual(bEncoded, v.bearer.encoded_note)
        XCTAssertTrue(isValidBearerNoteFfi(input: bEncoded))
        let bUri = try buildBearerClaimUriFfi(encodedNote: bEncoded, origin: nil)
        XCTAssertEqual(bUri, v.bearer.claim_uri)
        let bDecoded = try decodeBearerNoteFfi(input: bUri)
        XCTAssertEqual(bDecoded.bundleIndex, 1)
        XCTAssertEqual(bDecoded.memoIndex, 2)
        XCTAssertTrue(String(describing: bDecoded).contains("<REDACTED>"))
        let bPages = try planBearerInspectPagesFfi(encodedNote: bEncoded, programId: pid, totalBundles: 1000, totalMemos: 1000)
        XCTAssertEqual(bPages.addresses, v.bearer.inspect_bundle_pages)
        let bSibs = try planBearerInspectSiblingsFfi(encodedNote: bEncoded, programId: pid, siblingIndex: 0, totalSiblings: 500)
        XCTAssertEqual(bSibs.addresses, v.bearer.inspect_sibling_pages)
        let bNfs = try planBearerInspectNullifiersFfi(encodedNote: bEncoded, nullifier: nf, programId: pid, decoyNullifierCount: 0)
        XCTAssertEqual(bNfs.addresses, v.bearer.inspect_nullifiers)
        let hrwDecoys = try selectHrwPageDecoysFfi(
            decoyKey: try deriveDecoyKey(nk: alice.nk),
            namespace: "memo",
            epochBucket: 42,
            minSeq: 0,
            totalPages: 64,
            realSeqs: [3, 17],
            targetTotal: 8
        )
        XCTAssertEqual(hrwDecoys, v.bearer.hrw_decoys_memo_8_of_64)

        // Cross-SDK BOM & C1 control paymentId formatting parity through native UniFFI bearer inspection
        let bearerSecret = Data(repeating: 0x33, count: 32)
        for (rawPid, expectedDisp) in [
            ("0xefbbbf", v.xwing_memos.uri_bom_payment_id_formatted),
            ("0xc285", v.xwing_memos.uri_c1_payment_id_formatted),
        ] {
            let prep = try prepareBearerNoteFfi(
                secret: bearerSecret,
                rand32: nil,
                amount: 100_000,
                mint: wsolMintB58,
                paymentId: rawPid
            )
            let encNote = try encodeBearerNoteFfi(params: FfiEncodeBearerNoteParams(
                secret: bearerSecret,
                poolId: 0,
                bundleIndex: 0,
                memoIndex: 0,
                network: "mainnet"
            ))
            var amtPos = u64Be32(100_000)
            amtPos[15] = 0xD1
            let leaf = try poseidon2Hash3Ffi(
                a: prep.userPre,
                b: wsolAsset,
                c: amtPos
            )
            var bPage = Data(repeating: 0, count: 10_240)
            bPage.replaceSubrange(0..<8, with: Data("AUDQBN01".utf8))
            bPage[8] = 2
            bPage[10] = 1
            bPage.replaceSubrange(64..<96, with: leaf)
            var mPage = Data(repeating: 0, count: 9_824)
            mPage.replaceSubrange(0..<8, with: Data("AUDQMM01".utf8))
            mPage[8] = 2
            mPage[10] = 1
            mPage.replaceSubrange(64..<66, with: prep.memoEntry[0..<2])
            mPage.replaceSubrange(224..<256, with: prep.memoEntry[2..<34])
            mPage.replaceSubrange(2_784..<2_856, with: prep.memoEntry[34..<106])
            mPage.replaceSubrange(8_548..<8_556, with: Data(repeating: 0xFF, count: 8))
            let inspected = try verifyBearerNoteFromAccountsFfi(
                encodedNote: encNote,
                bundlePageData: bPage,
                memoPageData: mPage,
                siblingPageData: nil,
                nullifierPdaExists: false,
                programId: pid
            )
            XCTAssertEqual(inspected.paymentIdDisplay, expectedDisp)
        }

        // 7. Mode 1 SelectiveDisclosureProof & Mode 3 ThresholdBalanceProof (real BLS12-381 Groth16!)
        let parsedM1 = try parseSelectiveDisclosureProofJson(json: v.modes_1_and_3.mode1_receipt_json)
        XCTAssertEqual(parsedM1.poolId, 0)
        XCTAssertTrue(String(describing: parsedM1).contains("<REDACTED>"))
        let sd = parsedM1.proof
        XCTAssertEqual(sd.mint, wsolMintBytes)
        XCTAssertEqual(
            try exportSelectiveDisclosureProofJson(proof: sd, poolId: parsedM1.poolId),
            v.modes_1_and_3.mode1_receipt_json
        )
        // Strict canonical JSON rejection: slotInBundle=256 and non-integer protocolVersion=2.0 must fail
        let badSlot = v.modes_1_and_3.mode1_receipt_json.replacingOccurrences(of: "\"slotInBundle\": 0", with: "\"slotInBundle\": 256")
        XCTAssertNotEqual(badSlot, v.modes_1_and_3.mode1_receipt_json)
        XCTAssertThrowsError(try parseSelectiveDisclosureProofJson(json: badSlot))
        let badVer = v.modes_1_and_3.mode1_receipt_json.replacingOccurrences(of: "\"protocolVersion\": 2", with: "\"protocolVersion\": 2.0")
        XCTAssertNotEqual(badVer, v.modes_1_and_3.mode1_receipt_json)
        XCTAssertThrowsError(try parseSelectiveDisclosureProofJson(json: badVer))
        XCTAssertTrue(try verifySelectiveDisclosureFieldConsistency(proof: sd))
        XCTAssertTrue(try verifySelectiveDisclosureProof(
            proof: sd,
            bundleLeaf: hexToData(v.forest.inserted_leaves_hex[0]),
            siblingRecordOpt: nil
        ))
        XCTAssertTrue(String(describing: sd).contains("<REDACTED>"))

        let m3Ch = try deriveGatewayHoldingsChallengeFfi(
            verifierDomain: v.modes_1_and_3.mode3_verifier_domain,
            mint: wsolMintB58,
            bucketIndex: 0
        )
        XCTAssertEqual(dataToHex(m3Ch), v.modes_1_and_3.mode3_challenge_hex)

        let m3Ctx = try computeBalanceProofCtxHashFfi(
            programId: pid,
            poolId: 0,
            vkId: 0,
            mint: wsolMintB58,
            minThreshold: 10_000_000,
            subThreshold: 10_000_000,
            subIndex: 0,
            subCount: 1,
            verifierDomain: v.modes_1_and_3.mode3_verifier_domain,
            challenge: m3Ch,
            expiresAtUnix: 1_900_000_000
        )
        XCTAssertEqual(dataToHex(m3Ctx), v.modes_1_and_3.mode3_ctx_hash_hex)

        let m3Json = try decodeBalanceProofHeaderFfi(header: v.modes_1_and_3.mode3_header)
        let m3Exp = FfiBalanceProofExpectation(
            programId: pid,
            poolId: 0,
            expectedVkId: 0,
            mint: wsolMintB58,
            minThreshold: 10_000_000,
            verifierDomain: v.modes_1_and_3.mode3_verifier_domain,
            challenge: m3Ch,
            nowUnixOverride: 1_800_000_000,
            checkExpiry: true,
            requireExpiry: true,
            allowRetiredVkCheckpoints: false,
            maxSubProofs: 8
        )
        let m3Summary = try verifyThresholdBalanceProofCryptoFfi(proofJson: m3Json, expectation: m3Exp)
        XCTAssertEqual(m3Summary.provenThreshold, 10_000_000)
        XCTAssertEqual(m3Summary.subProofCount, 1)
        XCTAssertEqual(m3Summary.uniqueNullifiers[0], v.groth16_abi.nf0_hex)
        let m3Rpc = try balanceProofRpcAccountsFfi(proofJson: m3Json, expectation: m3Exp)
        XCTAssertEqual(m3Rpc.rootsPda, p.roots.address)
        XCTAssertEqual(m3Rpc.nullifierPdas.count, 1)

        // 8. Native BLS12-381 Groth16 Proving against Frozen Ceremony Keys (`4,457 B` -> `480 B`)
        let witnessBytes = hexToData(v.groth16_abi.witness_hex)
        XCTAssertEqual(witnessBytes.count, v.groth16_abi.witness_bytes_len)
        let proved = try proveJoinsplitWitnessBytes(
            witnessBytes: witnessBytes,
            seed32: hexToData(v.groth16_abi.prove_seed_hex)
        )
        XCTAssertEqual(proved.count, v.groth16_abi.prove_output_len)
        XCTAssertEqual(dataToHex(proved[0..<192]), v.groth16_abi.proof_192_hex)
        XCTAssertEqual(dataToHex(proved[192..<224]), v.groth16_abi.nf0_hex)
        XCTAssertEqual(dataToHex(proved[224..<256]), v.groth16_abi.nf1_hex)
        XCTAssertEqual(dataToHex(proved[256..<288]), v.groth16_abi.cm0_hex)
        XCTAssertEqual(dataToHex(proved[288..<320]), v.groth16_abi.cm1_hex)
        XCTAssertEqual(dataToHex(proved[320..<352]), v.groth16_abi.cm2_hex)
        XCTAssertEqual(dataToHex(proved[352..<384]), v.groth16_abi.b_inner_hex)

        // 9. CompactWalletStore, fail-closed untrusted cache, and coin selection
        let storeJson = try compactStoreNewJson(poolId: 0, birthdaySlot: 12345)
        let summary = try compactStoreSummaryFfi(storeJson: storeJson)
        XCTAssertEqual(summary.poolId, 0)
        XCTAssertEqual(summary.birthdaySlot, 12345)
        let restoredJson = try compactStoreFromUntrustedCacheJson(
            backupJson: storeJson,
            expectedPoolId: 0,
            trustedBirthdaySlot: 999
        )
        let restoredSummary = try compactStoreSummaryFfi(storeJson: restoredJson)
        XCTAssertEqual(restoredSummary.birthdaySlot, 999)
        XCTAssertThrowsError(try compactStoreFromUntrustedCacheJson(
            backupJson: storeJson,
            expectedPoolId: 7,
            trustedBirthdaySlot: 999
        ))
        _ = execRfdBlind
    }
}
