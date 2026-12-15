import CryptoKit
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

        let c = getProtocolConstants()
        XCTAssertEqual(c.protocolVersion, 1)
        XCTAssertEqual(c.treeDepth, 31)
        XCTAssertEqual(c.imtDepth, 30)

        let wallets = v["wallets"] as! [String: Any]
        let aliceV = wallets["alice"] as! [String: Any]
        let bobV = wallets["bob"] as! [String: Any]
        let aliceSeed = hexToData(aliceV["master_seed_hex"] as! String)
        let bobSeed = hexToData(bobV["master_seed_hex"] as! String)
        let alice = try deriveWalletFromSeed(masterSeed: aliceSeed)
        let bob = try deriveWalletFromSeed(masterSeed: bobSeed)

        XCTAssertEqual(dataToHex(alice.spendSk), aliceV["spend_sk_hex"] as! String)
        XCTAssertEqual(dataToHex(alice.spendPk), aliceV["spend_pk_hex"] as! String)
        XCTAssertEqual(alice.compactAddress, aliceV["compact_address"] as! String)
        XCTAssertEqual(bob.fullAddress, bobV["full_address"] as! String)

        let decC = try decodeCompactAddress(addr: bob.compactAddress)
        XCTAssertEqual(decC.spendPk, bob.spendPk)
        XCTAssertEqual(decC.kemId, bob.kemId)

        let bearerV = v["bearer_link"] as! [String: Any]
        let encodedBearer = bearerV["encoded"] as! String
        let decB = try decodeBearerLink(encoded: encodedBearer)
        XCTAssertEqual(dataToHex(decB.bearerSeed), bearerV["bearer_seed_hex"] as! String)
        XCTAssertEqual(try encodeBearerLink(link: decB), encodedBearer)

        let pid = v["program_id"] as! String
        let wsolMint = v["wsol_mint"] as! String
        let pdas = v["pdas"] as! [String: Any]
        XCTAssertEqual(dataToHex(try deriveAssetId(mintBase58: wsolMint)), v["wsol_asset_id_hex"] as! String)
        XCTAssertEqual(try derivePoolPda(programId: pid).address, (pdas["pool"] as! [String: Any])["address"] as! String)
        XCTAssertEqual(try deriveEscrowPda(programId: pid, shard: 7).address, (pdas["escrow_7"] as! [String: Any])["address"] as! String)
        XCTAssertEqual(try deriveLedgerPagePda(programId: pid, seq: 0).address, (pdas["ledger_page_0"] as! [String: Any])["address"] as! String)
        XCTAssertEqual(try deriveKemPagePda(programId: pid, seq: 0).address, (pdas["kem_page_0"] as! [String: Any])["address"] as! String)

        let p2 = v["poseidon2_kb"] as! [String: Any]
        XCTAssertEqual(dataToHex(try poseidon2Sponge1(domain: 1, a: alice.spendSk)), p2["sponge1_dom_pk_hex"] as! String)
        XCTAssertEqual(dataToHex(try zeroCommitmentDigest(level: 31)), p2["zero_level_31_hex"] as! String)

        let xw = v["xwing"] as! [String: Any]
        let encap = try xwingEncapsulateDeterministic(xwingPk: bob.xwingPk, eseed: hexToData(xw["eseed_hex"] as! String))
        XCTAssertEqual(dataToHex(encap.ciphertext), xw["ciphertext_hex"] as! String)
        XCTAssertEqual(dataToHex(encap.channelSs), xw["channel_ss_hex"] as! String)
        XCTAssertEqual(try xwingDecapsulate(seed: bob.xwingSeed, ciphertext: encap.ciphertext), encap.sharedSecret)

        let memos = v["memos"] as! [String: Any]
        let depV = memos["deposit"] as! [String: Any]
        let aid = hexToData(v["wsol_asset_id_hex"] as! String)
        let dep = try encodeDepositMemoFfi(
            sharedSs: alice.selfSs,
            depNonce: hexToData(depV["dep_nonce_hex"] as! String),
            recipientPk: alice.spendPk,
            assetId: aid,
            amount: (depV["amount"] as! NSNumber).uint64Value,
            isChannel: false
        )
        XCTAssertEqual(dataToHex(dep.memo21), depV["memo21_hex"] as! String)
        XCTAssertEqual(dataToHex(dep.commitment), depV["commitment_hex"] as! String)

        let nf0 = try computeNullifier(nk: alice.nk, commitment: dep.commitment, leafIdx: 0)
        XCTAssertEqual(dataToHex(nf0), depV["nullifier_leaf0_hex"] as! String)

        let cardV = v["spending_card_lms_h10"] as! [String: Any]
        let card = try deriveSpendingCardFfi(masterSeed: aliceSeed, cardNonce: 0)
        XCTAssertEqual(dataToHex(card.lmsRoot), cardV["lms_root_hex"] as! String)
        let cardPdaDerived = try deriveCardPda(programId: pid, lmsRoot: card.lmsRoot, lmsI: card.lmsI, recHash: card.recHash)
        XCTAssertEqual(cardPdaDerived.address, cardV["card_pda"] as! String)
        let sig = try lmsCardSignPay(
            cardSeed: card.cardSeed,
            lmsI: card.lmsI,
            q: 0,
            cardPdaB58: cardV["card_pda"] as! String,
            cardAtaB58: cardV["src_ata"] as! String,
            dstAtaB58: cardV["dst_ata"] as! String,
            amount: (cardV["pay_amount"] as! NSNumber).uint64Value,
            nonceCOpt: hexToData(cardV["nonce_c_hex"] as! String)
        )
        let sigHash = Data(SHA256.hash(data: sig))
        XCTAssertEqual(dataToHex(sigHash), cardV["sig_sha256_hex"] as! String)

        let treesV = v["trees"] as! [String: Any]
        let imtRoot = try computeImtRootAfterInserts(nullifiers: [nf0, hexToData(treesV["imt_nf1_hex"] as! String)])
        XCTAssertEqual(dataToHex(imtRoot), treesV["imt_after_2_root_hex"] as! String)
    }
}
