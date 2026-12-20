import Foundation
import XCTest
@testable import AudrenSDK

final class ConformanceTests: XCTestCase {
    private func hexToData(_ hex: String) -> Data {
        var data = Data(capacity: hex.count / 2)
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            let byte = UInt8(hex[idx..<next], radix: 16)!
            data.append(byte)
            idx = next
        }
        return data
    }

    private func dataToHex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    func testMatchesCanonicalVectorsByteForByte() throws {
        let thisFile = URL(fileURLWithPath: #filePath)
        let repoRoot = thisFile
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let vecUrl = repoRoot.appendingPathComponent("spec/test-vectors.json")
        let raw = try Data(contentsOf: vecUrl)
        let v = try JSONSerialization.jsonObject(with: raw) as! [String: Any]

        let c = audrenProtocolConstants()
        XCTAssertEqual(c.protocolVersion, 1)
        XCTAssertEqual(c.merkleDepth4ary, 11)
        XCTAssertEqual(c.epochCapacity, 889_192_448)
        XCTAssertEqual(c.imtDepth, 30)
        XCTAssertEqual(c.cardMaxTaps, 1024)

        let wallets = v["wallets"] as! [String: Any]
        let aliceV = wallets["alice"] as! [String: Any]
        let bobV = wallets["bob"] as! [String: Any]
        let aliceSeed = hexToData(aliceV["master_seed_hex"] as! String)
        let bobSeed = hexToData(bobV["master_seed_hex"] as! String)
        let alice = try audrenWalletFromSeed(masterSeed: aliceSeed)
        let bob = try audrenWalletFromSeed(masterSeed: bobSeed)

        XCTAssertEqual(dataToHex(alice.spendSk), aliceV["spend_sk_hex"] as! String)
        XCTAssertEqual(dataToHex(alice.nk), aliceV["nk_hex"] as! String)
        XCTAssertEqual(dataToHex(alice.ownerPk), aliceV["owner_pk_hex"] as! String)
        XCTAssertEqual(dataToHex(alice.xwingPk), aliceV["xwing_pk_hex"] as! String)
        XCTAssertEqual(alice.fullAddress, aliceV["full_address"] as! String)
        XCTAssertEqual(alice.fvkBech32, aliceV["fvk_bech32"] as! String)
        XCTAssertEqual(alice.ivkBech32, aliceV["ivk_bech32"] as! String)
        XCTAssertEqual(bob.fullAddress, bobV["full_address"] as! String)

        let compactAddr = bobV["compact_address"] as! String
        let decC = try audrenDecodeCompactAddress(addr: compactAddr)
        XCTAssertEqual(decC.ownerPk, bob.ownerPk)
        XCTAssertEqual(try audrenEncodeCompactAddress(ownerPk: decC.ownerPk, dirOwner: decC.dirOwner), compactAddr)

        let bearerV = v["bearer"] as! [String: Any]
        let decB = try audrenDecodeBearerLink(link: bearerV["link"] as! String)
        XCTAssertEqual(dataToHex(decB.ownerPk), bearerV["owner_pk_hex"] as! String)

        let pid = v["program_id"] as! String
        let assets = v["assets"] as! [String: Any]
        let wsolAsset = hexToData(assets["wsol_asset_id_hex"] as! String)
        let pdas = v["pdas"] as! [String: Any]
        XCTAssertEqual(try audrenPdaPoolConfig(programId: pid, epoch: 0).address, (pdas["pool_config_0"] as! [String: Any])["address"] as! String)
        XCTAssertEqual(try audrenPdaMaspPool(programId: pid, epoch: 0).address, (pdas["masp_pool_0"] as! [String: Any])["address"] as! String)
        XCTAssertEqual(try audrenPdaRootHist(programId: pid, epoch: 0).address, (pdas["root_hist_0"] as! [String: Any])["address"] as! String)
        XCTAssertEqual(try audrenPdaCheckpointRing(programId: pid, epoch: 0).address, (pdas["checkpoint_ring_0"] as! [String: Any])["address"] as! String)
        XCTAssertEqual(try audrenPdaAssetVault(programId: pid, epoch: 0, assetId: wsolAsset).address, (pdas["asset_vault_wsol"] as! [String: Any])["address"] as! String)
        XCTAssertEqual(try audrenPdaVaultAta(programId: pid, epoch: 0, assetId: wsolAsset).address, (pdas["vault_ata_wsol"] as! [String: Any])["address"] as! String)
        XCTAssertEqual(try audrenPdaLeafPage(programId: pid, epoch: 0, pageId: 0).address, (pdas["leaf_page_0"] as! [String: Any])["address"] as! String)
        XCTAssertEqual(try audrenPdaNfPage(programId: pid, epoch: 0, pageId: 0).address, (pdas["nf_page_0"] as! [String: Any])["address"] as! String)
        XCTAssertEqual(try audrenPdaMemoPage(programId: pid, epoch: 0, pageId: 0).address, (pdas["memo_page_0"] as! [String: Any])["address"] as! String)
        XCTAssertEqual(try audrenPdaCtPage(programId: pid, epoch: 0, pageId: 0).address, (pdas["ct_page_0"] as! [String: Any])["address"] as! String)
        XCTAssertEqual(try audrenPdaProofState(programId: pid, payer: bobV["dir_owner"] as! String, nonce: 42).address, (pdas["proof_state_42"] as! [String: Any])["address"] as! String)

        let p2 = v["poseidon2_kb"] as! [String: Any]
        let rho0 = hexToData(p2["rho0_hex"] as! String)
        let amt0 = (p2["amount0"] as! NSNumber).uint64Value
        let cm0 = try audrenHashNote(ownerPk: alice.ownerPk, rho: rho0, amount: amt0, assetId: wsolAsset)
        XCTAssertEqual(dataToHex(cm0), p2["cm0_hex"] as! String)
        let nf0 = try audrenHashNullifier(nk: alice.nk, rho: rho0, globalPos: 0)
        XCTAssertEqual(dataToHex(nf0), p2["nf0_pos0_hex"] as! String)

        let xw = v["xwing_and_channels"] as! [String: Any]
        let xwRef = hexToData(xw["inv_ref_hex"] as! String)
        let sent = try audrenXwingSendDeterministic(
            bobOwnerPk: bob.ownerPk,
            bobXwingPk: bob.xwingPk,
            amount: (xw["amount"] as! NSNumber).uint64Value,
            assetId: wsolAsset,
            invRef11: xwRef,
            coins64: hexToData(xw["coins_hex"] as! String)
        )
        XCTAssertEqual(dataToHex(sent.mail1166), xw["mail_1166_hex"] as! String)
        let rec = try audrenXwingReceive(bobMasterSeed: bobSeed, mail1166: sent.mail1166, expectedCm: sent.commitment)
        XCTAssertEqual(rec.amount, (xw["amount"] as! NSNumber).uint64Value)
        XCTAssertEqual(rec.invRef, xwRef)

        let sbV = v["self_backup_and_defi"] as! [String: Any]
        let sbRef = hexToData(sbV["sb_inv_ref_hex"] as! String)
        let sb = try audrenSelfBackupSeal(
            fvkBech32: alice.fvkBech32,
            amount: amt0,
            assetId: wsolAsset,
            invRef11: sbRef,
            nonce12: hexToData(sbV["sb_nonce_hex"] as! String)
        )
        XCTAssertEqual(dataToHex(sb.memo55), sbV["sb_memo55_hex"] as! String)

        let cardV = v["spending_card"] as! [String: Any]
        let wsolMintBytes = Data([6, 155, 136, 87, 254, 171, 129, 132, 251, 104, 127, 99, 70, 24, 192, 53, 218, 196, 57, 220, 26, 235, 59, 85, 152, 160, 240, 0, 0, 0, 0, 1])
        let cder = try audrenCardDerive(
            programId: pid,
            masterSeed: aliceSeed,
            cardNonce: 0,
            assetKind: 1,
            mintBytes: wsolMintBytes,
            reclaimDest: cardV["reclaim_dest"] as! String,
            inactivitySlots: 200
        )
        XCTAssertEqual(cder.cardPda, cardV["card_pda"] as! String)
        XCTAssertEqual(cder.cardAta, cardV["card_ata"] as! String)
        XCTAssertEqual(dataToHex(cder.wotsRoot), cardV["wots_root_hex"] as! String)
        let recSig = try audrenCardSignReclaim(
            programId: pid,
            masterSeed: aliceSeed,
            cardNonce: 0,
            assetKind: 1,
            mintBytes: wsolMintBytes,
            reclaimDest: cardV["reclaim_dest"] as! String,
            inactivitySlots: 200
        )
        XCTAssertEqual(dataToHex(recSig), cardV["reclaim_sig_576_hex"] as! String)
        XCTAssertTrue(try audrenCardVerifyReclaim(
            cardId: cder.cardId,
            cardPda: cder.cardPda,
            recoveryRoot: cder.recoveryRoot,
            reclaimDest: cardV["reclaim_dest"] as! String,
            sig576: recSig
        ))

        // Verify mobile DeFi ticket candidate derivation + fast 4-hash card recovery parity
        let tktCands = try audrenDeriveDefiTicketCandidates(
            programId: pid,
            epoch: 0,
            spentNullifiers: [Data(repeating: 0xAA, count: 32)]
        )
        XCTAssertEqual(tktCands.count, 1)
        XCTAssertEqual(
            tktCands[0].ticketPda,
            try audrenPdaDefiTicket(programId: pid, epoch: 0, nf1: Data(repeating: 0xAA, count: 32)).address
        )

        // Verify byte-for-byte cross-language Scoped Single-TX View Key (`audtx1...`) parity
        let expectedAudtx1 = "audtx1qyzqqqqqqqqqqqqqqqhkskgqqqqqqp5m3ptla2upsnakslmrgcvvqdw6csuacxht8d2e3g8sqqqqqqqpms05jzujyvssahylhel8gs9svw5k0rjk5v9usr6y9k4r42xdcar69ucttgkqu2jlgrvfwn23950n4yva7ffquftzf73hz8n9nkl7y66ffetz6v3sxgmz6vp3635nyx"
        let txViewKey = try audrenEncodeTxViewKey(
            cluster: "mainnet-beta",
            programId: pid,
            epoch: 0,
            globalPos: 0,
            amount: amt0,
            mintBytes: wsolMintBytes,
            ownerPk: alice.ownerPk,
            rho: rho0,
            invRef: Data("INV-2026-01".utf8),
            txSignature: nil
        )
        XCTAssertEqual(txViewKey, expectedAudtx1)
        let decTx = try audrenDecodeTxViewKey(encoded: txViewKey)
        XCTAssertEqual(decTx.cluster, "mainnet-beta")
        XCTAssertEqual(decTx.amount, amt0)
        XCTAssertEqual(decTx.invRef, Data("INV-2026-01".utf8))
        XCTAssertEqual(dataToHex(decTx.commitment), p2["cm0_hex"] as! String)
        var leafPage = Data(repeating: 0, count: 8_256)
        leafPage.replaceSubrange(0..<8, with: Data("AUDRLFP1".utf8))
        leafPage[16] = 1
        leafPage.replaceSubrange(64..<96, with: decTx.commitment)
        XCTAssertTrue(try audrenVerifyTxViewKeyLeafPage(encoded: txViewKey, leafPageData: leafPage, expectedProgramId: nil))
        leafPage[64] ^= 1
        XCTAssertFalse(try audrenVerifyTxViewKeyLeafPage(encoded: txViewKey, leafPageData: leafPage, expectedProgramId: nil))

        // Full-flags Native SOL + short 9-byte invRef + HAS_TX_SIG + HAS_CUSTOM_PID parity & C1 default-program pinning
        let expectedFullFlags = "audtx1qywsqqqqqqqqqqqqqpju68gqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqms05jzujyvssahylhel8gs9svw5k0rjk5v9usr6y9k4r42xdcar69ucttgkqu2jlgrvfwn23950n4yva7ffquftzf73hz8n9nkl7y66ffetz65f595crzqqq2424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424240wamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwaccs40l5"
        let customPid = "H5hM4fqRjygvCYXnp6dgFLgZ6o4uJ8Q9z7dAsTfapHmF"
        let fullFlagsKey = try audrenEncodeTxViewKey(
            cluster: "devnet",
            programId: customPid,
            epoch: 0,
            globalPos: 0,
            amount: 500_000_000,
            mintBytes: Data(repeating: 0, count: 32),
            ownerPk: alice.ownerPk,
            rho: rho0,
            invRef: Data("INV-Q4-01".utf8),
            txSignature: Data(repeating: 0x55, count: 64)
        )
        XCTAssertEqual(fullFlagsKey, expectedFullFlags)
        let decFull = try audrenDecodeTxViewKey(encoded: fullFlagsKey)
        var lpCustom = Data(repeating: 0, count: 8_256)
        lpCustom.replaceSubrange(0..<8, with: Data("AUDRLFP1".utf8))
        lpCustom[16] = 1
        lpCustom.replaceSubrange(64..<96, with: decFull.commitment)
        XCTAssertFalse(try audrenVerifyTxViewKeyLeafPage(encoded: fullFlagsKey, leafPageData: lpCustom, expectedProgramId: nil))
        XCTAssertTrue(try audrenVerifyTxViewKeyLeafPage(encoded: fullFlagsKey, leafPageData: lpCustom, expectedProgramId: customPid))
    }
}
