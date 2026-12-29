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

        // The wallet record carries no spend authority; `spend_sk` only leaves through its dedicated export.
        let aliceSpendSk = try audrenExportSpendKey(masterSeed: aliceSeed)
        XCTAssertEqual(dataToHex(aliceSpendSk), aliceV["spend_sk_hex"] as! String)
        XCTAssertEqual(try audrenHashPk(spendSk: aliceSpendSk, nk: alice.nk), alice.ownerPk)
        // `print(wallet)` / string interpolation / `dump` use the redacted Rust formatter.
        for printed in ["\(alice)", String(describing: alice), String(reflecting: alice)] {
            XCTAssertTrue(printed.contains("<REDACTED>"))
            XCTAssertFalse(printed.contains(alice.fvkBech32))
            XCTAssertFalse(printed.contains(alice.ivkBech32))
        }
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
        let xwAmount = (xw["amount"] as! NSNumber).uint64Value
        let sent = try audrenXwingSend(
            bobOwnerPk: bob.ownerPk,
            bobXwingPk: bob.xwingPk,
            amount: xwAmount,
            assetId: wsolAsset,
            invRef11: xwRef,
            coins64: hexToData(xw["coins_hex"] as! String)
        )
        XCTAssertEqual(dataToHex(sent.mail1166), xw["mail_1166_hex"] as! String)
        let rec = try audrenXwingReceive(bobMasterSeed: bobSeed, mail1166: sent.mail1166, onChainCommitment: sent.commitment)
        XCTAssertEqual(rec.amount, xwAmount)
        XCTAssertEqual(rec.invRef, xwRef)
        // A mail only opens against the on-chain commitment it was paid into.
        XCTAssertThrowsError(try audrenXwingReceive(bobMasterSeed: bobSeed, mail1166: sent.mail1166, onChainCommitment: cm0))
        // Default coins are fresh OS randomness: two mails never share a KEM ciphertext, key or nonce.
        let rndA = try audrenXwingSend(bobOwnerPk: bob.ownerPk, bobXwingPk: bob.xwingPk, amount: xwAmount, assetId: wsolAsset, invRef11: xwRef, coins64: nil)
        let rndB = try audrenXwingSend(bobOwnerPk: bob.ownerPk, bobXwingPk: bob.xwingPk, amount: xwAmount, assetId: wsolAsset, invRef11: xwRef, coins64: nil)
        XCTAssertNotEqual(rndA.mail1166, rndB.mail1166)
        XCTAssertEqual(try audrenXwingReceive(bobMasterSeed: bobSeed, mail1166: rndA.mail1166, onChainCommitment: rndA.commitment).amount, xwAmount)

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
        XCTAssertEqual(
            try audrenSelfBackupOpen(fvkBech32: alice.fvkBech32, viewTag: sb.viewTag, memo55: sb.memo55, onChainCommitment: sb.commitment).amount,
            amt0
        )
        let sbRndA = try audrenSelfBackupSeal(fvkBech32: alice.fvkBech32, amount: amt0, assetId: wsolAsset, invRef11: sbRef, nonce12: nil)
        let sbRndB = try audrenSelfBackupSeal(fvkBech32: alice.fvkBech32, amount: amt0, assetId: wsolAsset, invRef11: sbRef, nonce12: nil)
        XCTAssertNotEqual(sbRndA.rho, sbRndB.rho)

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

        // Cold reclaim of a card found on chain: the call derives the address itself, and signs (the
        // same bytes as above) only for the wallet's own card on the card's own cluster.
        let cardAtaBytes = try audrenPdaCardAta(programId: pid, cardPda: cder.cardPda).bytes
        func cardAccount(wotsRoot: Data) -> Data {
            var d = Data(repeating: 0, count: 288)
            d.replaceSubrange(0..<8, with: Data("AUDRCRD1".utf8))
            d.replaceSubrange(8..<40, with: cder.cardId)
            d.replaceSubrange(40..<72, with: wotsRoot)
            d[72] = 1
            d.replaceSubrange(80..<112, with: wsolMintBytes)
            d.replaceSubrange(144..<176, with: cder.recoveryRoot)
            d.replaceSubrange(176..<208, with: Data(repeating: 0x55, count: 32)) // reclaim_dest
            d[208] = 200
            d.replaceSubrange(224..<256, with: cardAtaBytes)
            d.replaceSubrange(256..<288, with: cder.configHash)
            return d
        }
        let ownCard = cardAccount(wotsRoot: cder.wotsRoot)
        let foundCard = try audrenMatchCardAccount(masterSeed: aliceSeed, cardAccountData: ownCard, cluster: "mainnet-beta", maxNonce: 8)
        XCTAssertEqual(foundCard?.cardPda, cder.cardPda)
        XCTAssertEqual(
            try audrenCardSignColdReclaim(masterSeed: aliceSeed, cardAccountData: ownCard, cardAddress: cder.cardPda, cluster: "mainnet-beta"),
            recSig
        )
        XCTAssertNil(try audrenMatchCardAccount(masterSeed: aliceSeed, cardAccountData: ownCard, cluster: "devnet", maxNonce: 8))
        XCTAssertThrowsError(
            try audrenMatchCardAccount(masterSeed: aliceSeed, cardAccountData: ownCard, cluster: "devnet", maxNonce: 8, nonceOffsets: [0]),
            "a mainnet card number is refused on devnet"
        )
        XCTAssertThrowsError(
            try audrenCardSignColdReclaim(masterSeed: aliceSeed, cardAccountData: ownCard, cardAddress: cder.cardPda, cluster: "devnet"),
            "a devnet flow must not produce a signature that a mainnet card accepts"
        )
        XCTAssertThrowsError(
            try audrenCardSignColdReclaim(masterSeed: aliceSeed, cardAccountData: ownCard, cardAddress: cder.cardAta, cluster: "mainnet-beta"),
            "another address is not the wallet's card"
        )
        XCTAssertThrowsError(try audrenCardSignColdReclaim(
            masterSeed: aliceSeed, cardAccountData: cardAccount(wotsRoot: Data(repeating: 0x66, count: 32)),
            cardAddress: cder.cardPda, cluster: "mainnet-beta"
        ))
        XCTAssertThrowsError(try audrenCardSignColdReclaimFast(
            recoverySeed: Data(repeating: 1, count: 32), cardId: cder.cardId, cardPda: cder.cardPda, reclaimDest: cardV["reclaim_dest"] as! String
        ), "signing for an unchecked address is refused")

        // A bearer link string is spend authority: it must not appear when the record, or a result
        // that contains it, is printed.
        let bearer = try audrenCreateSenderBearerLink(
            masterSeed: aliceSeed, programId: pid, cluster: "mainnet-beta", epoch: 0, linkIndex: 0,
            mintBytes: Data(repeating: 0, count: 32)
        )
        XCTAssertTrue(bearer.link.hasPrefix("audb1"))
        // The link is funded with a sealed memo, not with the record's own `rho`, which nobody can find.
        let solAsset = try audrenDeriveAssetId(mintBytes: Data(repeating: 0, count: 32))
        let funding = try audrenSealBearerFundingMemo(bearerSeed: bearer.bearerSeed, amount: 500, assetId: solAsset)
        XCTAssertNotEqual(funding.rho, bearer.rho)
        XCTAssertEqual(funding.memo55.count, 55)
        XCTAssertEqual(
            funding.commitment, try audrenHashNote(ownerPk: bearer.ownerPk, rho: funding.rho, amount: 500, assetId: solAsset)
        )
        XCTAssertThrowsError(try audrenSealBearerFundingMemo(bearerSeed: bearer.bearerSeed, amount: 0, assetId: solAsset))
        let discovered = FfiDiscoveredBearerLink(
            linkIndex: 0, status: "claimable", link: bearer.link, bearerSeed: bearer.bearerSeed, allNotes: [], unspentNotes: []
        )
        let scanResult = FfiSenderBearerScanResult(links: [discovered], nextUnusedIndex: 1, truncated: false)
        for printed in ["\(bearer)", String(reflecting: bearer), "\(discovered)", "\(scanResult)", String(reflecting: scanResult), "\([discovered])"] {
            XCTAssertFalse(printed.contains(bearer.link), printed)
            XCTAssertTrue(printed.contains("<REDACTED>"), printed)
        }

        // Card taps: the canonical vector proof verifies, signing is deterministic per payment, and a
        // leaf below the host-persisted counter is refused.
        let merchantAta = cardV["merchant_ata"] as! String
        XCTAssertTrue(try audrenCardVerifyTap(
            cardId: cder.cardId, cardPda: cder.cardPda, wotsRoot: cder.wotsRoot, leafIdx: 0, expirySlot: 10_000,
            recipient: merchantAta, relayer: nil, amount: 5_000_000, fee: 0, flags: 0,
            proof896: hexToData(cardV["pay_tap0_proof_896_hex"] as! String)
        ))
        func signTap(_ persistedNextTap: UInt16, _ leafIdx: UInt16, _ amount: UInt64) throws -> Data {
            try audrenCardSignTap(
                programId: pid, masterSeed: aliceSeed, cardNonce: 0, assetKind: 1, mintBytes: wsolMintBytes,
                reclaimDest: cardV["reclaim_dest"] as! String, inactivitySlots: 200,
                persistedNextTap: persistedNextTap, leafIdx: leafIdx, recipient: merchantAta, relayer: nil,
                amount: amount, fee: 0, flags: 0, expirySlot: 10_000
            )
        }
        let tap = try signTap(0, 0, 5_000_000)
        XCTAssertEqual(tap, try signTap(0, 0, 5_000_000), "identical retry must return the identical one-time signature")
        XCTAssertTrue(try audrenCardVerifyTap(
            cardId: cder.cardId, cardPda: cder.cardPda, wotsRoot: cder.wotsRoot, leafIdx: 0, expirySlot: 10_000,
            recipient: merchantAta, relayer: nil, amount: 5_000_000, fee: 0, flags: 0, proof896: tap
        ))
        XCTAssertThrowsError(try signTap(1, 0, 5_000_000))
        XCTAssertThrowsError(try signTap(1, 0, 6_000_000))
        XCTAssertNoThrow(try signTap(1, 1, 6_000_000))

        // Cross-language `card_signing_rand16` vector: the signing randomness (first 16 bytes of the
        // 896 B proof) must equal the pinned bytes in every SDK.
        let r16 = v["card_signing_rand16"] as! [String: Any]
        let r16Tap = r16["tap"] as! [String: String]
        let r16Swap = r16["swap"] as! [String: String]
        XCTAssertEqual(r16Tap["card_id_hex"], dataToHex(cder.cardId))
        let tapLeaf = UInt16(r16Tap["leaf_idx"]!)!
        let vecTap = try audrenCardSignTap(
            programId: pid, masterSeed: aliceSeed, cardNonce: 0, assetKind: 1, mintBytes: wsolMintBytes,
            reclaimDest: cardV["reclaim_dest"] as! String, inactivitySlots: 200,
            persistedNextTap: tapLeaf, leafIdx: tapLeaf, recipient: r16Tap["recipient"]!, relayer: r16Tap["relayer"]!,
            amount: UInt64(r16Tap["amount"]!)!, fee: UInt64(r16Tap["fee"]!)!, flags: UInt8(r16Tap["flags"]!)!,
            expirySlot: UInt64(r16Tap["expiry_slot"]!)!
        )
        XCTAssertEqual(dataToHex(vecTap.prefix(16)), r16Tap["rand16_hex"]!)
        let swapLeaf = UInt16(r16Swap["leaf_idx"]!)!
        let vecSwap = try audrenCardSignSwap(
            programId: pid, masterSeed: aliceSeed, cardNonce: 0, assetKind: 1, mintBytes: wsolMintBytes,
            reclaimDest: cardV["reclaim_dest"] as! String, inactivitySlots: 200,
            persistedNextTap: swapLeaf, leafIdx: swapLeaf, dstAta: r16Swap["dst_ata"]!, routerProg: r16Swap["router_prog"]!,
            boundPayer: r16Swap["bound_payer"]!, maxIn: UInt64(r16Swap["max_in"]!)!, minOut: UInt64(r16Swap["min_out"]!)!,
            flags: UInt8(r16Swap["flags"]!)!, expirySlot: UInt64(r16Swap["expiry_slot"]!)!,
            routerIxHash: hexToData(r16Swap["router_ix_hash_hex"]!), routerAccsHash: hexToData(r16Swap["router_accs_hash_hex"]!)
        )
        XCTAssertEqual(dataToHex(vecSwap.prefix(16)), r16Swap["rand16_hex"]!)

        // DeFi escrow tickets are parsed from account data and matched locally among ALL program tickets.
        let ticketSize = Int(c.defiTicketSize)
        func ticket(_ epoch: UInt32, _ nf1: Data) -> Data {
            var d = Data(repeating: 0, count: ticketSize)
            d.replaceSubrange(0..<8, with: Data("AUDRTKT1".utf8))
            d[8] = UInt8(epoch)
            d[32] = 42
            d.replaceSubrange(56..<88, with: nf1)
            return d
        }
        let ownNf = Data(repeating: 0xAA, count: 32)
        let parsedTicket = try audrenParseDefiTicket(ticketAccountData: ticket(0, ownNf))
        XCTAssertEqual(parsedTicket.nf1, ownNf)
        XCTAssertEqual(parsedTicket.expirySlot, 42)
        XCTAssertThrowsError(try audrenParseDefiTicket(ticketAccountData: Data()), "a lamport-only address is not a ticket")
        let matched = try audrenMatchDefiTickets(
            programId: pid,
            epoch: 0,
            ticketAccounts: [ticket(0, Data(repeating: 0xBB, count: 32)), ticket(1, ownNf), Data(), ticket(0, ownNf)],
            ownNullifiers: [ownNf]
        )
        XCTAssertEqual(matched.count, 1)
        XCTAssertEqual(matched[0].ticket.epoch, 0, "a ticket of another epoch never matches")
        XCTAssertEqual(matched[0].ticketPda, try audrenPdaDefiTicket(programId: pid, epoch: 0, nf1: ownNf).address)
        XCTAssertEqual(matched[0].escrowAuthPda, try audrenPdaEscrowAuth(programId: pid, epoch: 0, nf1: ownNf).address)

        // A ledger read reports its cause by error case, never by message text.
        XCTAssertThrowsError(try audrenPlanLedgerFetch(poolData: Data(), cfgData: Data())) { error in
            guard case AudrenFfiError.MalformedAccount = error else {
                return XCTFail("expected MalformedAccount, got \(error)")
            }
        }

        // Mode 3: a relying party states three values (token, minimum, its own identity); every other
        // term defaults to the strict one. A grant that differs is refused by code before the proof is read.
        let zero32 = Data(repeating: 0, count: 32)
        let m3Snapshot = FfiPermissionSnapshot(slot: 1, epoch: 0, forestSeq: 0, forestHash: zero32, imtShards: [])
        func m3Grant(cluster: String = "mainnet-beta", minAmount: UInt64 = 1_000, ttl: UInt64 = 300,
                     pinned: FfiPermissionSnapshot? = nil, singleUse: Bool = true) -> FfiPermissionGrant {
            FfiPermissionGrant(
                grantId: Data(repeating: 9, count: 32), cluster: cluster, programId: pid, epoch: 0,
                recipient: "desk.example", purpose: "Eligibility", mintBytes: zero32, minAmount: minAmount,
                validFromSec: 0, validUntilSec: nil, cadenceSec: 0, maxUses: nil, proofTtlSec: ttl,
                historicalSnapshot: pinned, singleUse: singleUse, revokedAtSec: nil
            )
        }
        let m3Terms = FfiPermissionRequestTerms(
            requestNonce: Data(repeating: 8, count: 32), periodIndex: 0, issuedAtSec: 0, notBeforeSec: 0, expiresAtSec: 300
        )
        let m3Placeholder = FfiMode3Presentation(
            request: FfiPermissionRequest(
                grantId: Data(repeating: 9, count: 32), requestNonce: Data(repeating: 8, count: 32), periodIndex: 0,
                issuedAtSec: 0, notBeforeSec: 0, expiresAtSec: 300, snapshot: m3Snapshot
            ),
            proof: FfiMode3Proof(
                suiteId: 0, programId: pid, epoch: 0, expiresAtSlot: 0, verifierId: Data(), scopeId: 1, proof: Data(),
                nf1: Data(), nf2: nil, cmSurplus: Data(), imtShard1: 0, imtNextIdx1: 0, imtWitness1: Data(),
                imtShard2: nil, imtNextIdx2: nil, imtWitness2: nil, threshold: 0, assetId: Data(), challenge: Data()
            )
        )
        let desk = FfiGrantExpectations(mintBytes: zero32, minAmount: 1_000, recipient: "desk.example")
        func m3Code(_ grant: FfiPermissionGrant, _ terms: FfiGrantExpectations) throws -> String? {
            try audrenVerifyMode3Presentation(
                expectations: terms, grant: grant, issuedTerms: m3Terms, presentation: m3Placeholder,
                poolData: Data(), imtShards: [], assetVaultData: Data(), scopeId: nil, nowSec: 1, currentSlot: 1
            ).code
        }
        XCTAssertEqual(try m3Code(m3Grant(cluster: "devnet"), desk), "ClusterMismatch")
        XCTAssertEqual(try m3Code(m3Grant(minAmount: 999), desk), "MinAmountMismatch")
        XCTAssertEqual(try m3Code(m3Grant(ttl: 3_601), desk), "TermsMismatch")
        XCTAssertEqual(try m3Code(m3Grant(singleUse: false), desk), "TermsMismatch")
        XCTAssertEqual(try m3Code(m3Grant(pinned: m3Snapshot), desk), "HistoricalSnapshotUntrusted")
        XCTAssertEqual(
            try m3Code(m3Grant(), FfiGrantExpectations(mintBytes: zero32, minAmount: 1_000, recipient: "rival.example")),
            "RecipientMismatch"
        )
        XCTAssertEqual(
            try m3Code(m3Grant(), FfiGrantExpectations(
                mintBytes: zero32, minAmount: 1_000, recipient: "desk.example", programId: "11111111111111111111111111111111"
            )),
            "ProgramMismatch"
        )
        // A grant that meets every term gets past them; the placeholder proof is then refused as input.
        XCTAssertThrowsError(try m3Code(m3Grant(), desk)) { error in
            guard case AudrenFfiError.InvalidInput = error else {
                return XCTFail("expected InvalidInput for the placeholder proof, got \(error)")
            }
        }

        // Router spec hashing over the flags the program sees: one account listed writable once and
        // read-only three times is writable everywhere, the authority is read-only everywhere, and an
        // account the transaction marks writable is writable. The System Program is read-only even when a
        // route lists it writable: Solana never lets a transaction write it.
        let wsol = "So11111111111111111111111111111111111111112"
        let usdc = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
        let systemProgram = "11111111111111111111111111111111"
        let listedRoute = [
            FfiRouterAccount(pubkey: wsol, isWritable: true), FfiRouterAccount(pubkey: wsol, isWritable: false),
            FfiRouterAccount(pubkey: pid, isWritable: true), FfiRouterAccount(pubkey: wsol, isWritable: false),
            FfiRouterAccount(pubkey: usdc, isWritable: false), FfiRouterAccount(pubkey: systemProgram, isWritable: true),
        ]
        let routerSpec = try audrenHashRouterSpec(
            routerIxData: Data("route".utf8), routerAccounts: listedRoute, outerWritable: [usdc], authority: pid
        )
        XCTAssertEqual(routerSpec.accounts.map { $0.isWritable }, [true, true, false, true, true, false])
        XCTAssertEqual(routerSpec.accounts.map { $0.pubkey }, listedRoute.map { $0.pubkey })
        XCTAssertEqual(dataToHex(routerSpec.routerAccsHash), "c59e64c662b6ec84fc07de1bdb96bb174ac95089674d01a06573c7463be53d2d")
        XCTAssertEqual(dataToHex(routerSpec.routerIxHash), "8a84e406c08ac9594f47222406598f7598e15c55f8044b04813e28c9dee70976")
        let routerSpecAgain = try audrenHashRouterSpec(
            routerIxData: Data("route".utf8), routerAccounts: routerSpec.accounts, outerWritable: [], authority: pid
        )
        XCTAssertEqual(routerSpecAgain.routerAccsHash, routerSpec.routerAccsHash)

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
        XCTAssertEqual(audrenInvRefText(invRef: decTx.invRef), "INV-2026-01")
        XCTAssertEqual(dataToHex(decTx.commitment), p2["cm0_hex"] as! String)
        var leafPage = Data(repeating: 0, count: 8_256)
        leafPage.replaceSubrange(0..<8, with: Data("AUDRLFP1".utf8))
        leafPage[16] = 1
        leafPage.replaceSubrange(64..<96, with: decTx.commitment)
        // The chain names a token by a 62-bit id; the pool's vault for that id names the mint.
        func vault(_ mint: Data, asset: Data? = nil, kind: UInt8 = 1) -> Data {
            var d = Data(repeating: 0, count: 288)
            d.replaceSubrange(0..<8, with: Data("AUDRVLT1".utf8))
            d.replaceSubrange(12..<20, with: asset ?? wsolAsset)
            d[20] = kind
            d.replaceSubrange(32..<64, with: mint)
            return d
        }
        XCTAssertTrue(try audrenVerifyTxViewKeyLeafPage(encoded: txViewKey, leafPageData: leafPage, assetVaultData: vault(wsolMintBytes), expectedProgramId: nil, expectedCluster: nil))
        XCTAssertFalse(
            try audrenVerifyTxViewKeyLeafPage(encoded: txViewKey, leafPageData: leafPage, assetVaultData: vault(wsolMintBytes), expectedProgramId: nil, expectedCluster: "devnet"),
            "a mainnet key must not verify against another cluster"
        )
        // Mode 1 receipt: preimage consistency is not verification; verification needs the on-chain leaf page.
        let receipt = FfiPaymentReceiptInput(
            epoch: 0, globalPos: 0, ownerPk: alice.ownerPk, rho: rho0, amount: amt0,
            mintBytes: wsolMintBytes, invRef11: Data(), commitment: decTx.commitment
        )
        let fakeAmount: UInt64 = 9_000_000_000_000
        let fabricated = FfiPaymentReceiptInput(
            epoch: 0, globalPos: 0, ownerPk: alice.ownerPk, rho: rho0, amount: fakeAmount, mintBytes: wsolMintBytes, invRef11: Data(),
            commitment: try audrenHashNote(ownerPk: alice.ownerPk, rho: rho0, amount: fakeAmount, assetId: wsolAsset)
        )
        XCTAssertTrue(try audrenPaymentReceiptIsPreimageConsistent(receipt: fabricated))
        XCTAssertFalse(try audrenVerifyPaymentReceipt(receipt: fabricated, leafPageData: leafPage, assetVaultData: vault(wsolMintBytes)))
        XCTAssertTrue(try audrenVerifyPaymentReceipt(receipt: receipt, leafPageData: leafPage, assetVaultData: vault(wsolMintBytes)))
        XCTAssertFalse(try audrenVerifyPaymentReceipt(receipt: receipt, leafPageData: Data(), assetVaultData: vault(wsolMintBytes)))
        let otherMint = Data(repeating: 7, count: 32)
        XCTAssertTrue(try audrenAssetVaultHoldsMint(assetVaultData: vault(wsolMintBytes), epoch: 0, mintBytes: wsolMintBytes))
        XCTAssertFalse(try audrenVerifyPaymentReceipt(receipt: receipt, leafPageData: leafPage, assetVaultData: vault(otherMint)))
        XCTAssertFalse(try audrenVerifyPaymentReceipt(receipt: receipt, leafPageData: leafPage, assetVaultData: Data()))
        XCTAssertFalse(
            try audrenVerifyTxViewKeyLeafPage(encoded: txViewKey, leafPageData: leafPage, assetVaultData: Data(), expectedProgramId: nil, expectedCluster: nil),
            "without its vault a token is not confirmed"
        )
        XCTAssertEqual(audrenInvRefText(invRef: Data("INV\u{202E}-1\n".utf8)), "INV-1")
        XCTAssertTrue("\(receipt)".contains("<REDACTED>"))
        leafPage[64] ^= 1
        XCTAssertFalse(try audrenVerifyTxViewKeyLeafPage(encoded: txViewKey, leafPageData: leafPage, assetVaultData: vault(wsolMintBytes), expectedProgramId: nil, expectedCluster: nil))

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
        let solMint = Data(repeating: 0, count: 32)
        let solVault = vault(solMint, asset: try audrenDeriveAssetId(mintBytes: solMint), kind: 0)
        XCTAssertFalse(try audrenVerifyTxViewKeyLeafPage(encoded: fullFlagsKey, leafPageData: lpCustom, assetVaultData: solVault, expectedProgramId: nil, expectedCluster: "devnet"))
        XCTAssertFalse(
            try audrenVerifyTxViewKeyLeafPage(encoded: fullFlagsKey, leafPageData: lpCustom, assetVaultData: solVault, expectedProgramId: customPid, expectedCluster: nil),
            "a devnet key must fail the default mainnet-beta expectation"
        )
        XCTAssertTrue(try audrenVerifyTxViewKeyLeafPage(encoded: fullFlagsKey, leafPageData: lpCustom, assetVaultData: solVault, expectedProgramId: customPid, expectedCluster: "devnet"))
    }
}
