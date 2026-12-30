import Foundation
import XCTest
@testable import AudrenSDK

/// The bindings against `spec/test-vectors.json`, the file every Audren SDK is tested with.
final class ConformanceTests: XCTestCase {
    private typealias Object = [String: Any]

    private static func bytes(_ hex: String) -> Data {
        var data = Data(capacity: hex.count / 2)
        var at = hex.startIndex
        while at < hex.endIndex {
            let next = hex.index(at, offsetBy: 2)
            data.append(UInt8(hex[at..<next], radix: 16)!)
            at = next
        }
        return data
    }

    private func bytes(_ hex: String) -> Data { Self.bytes(hex) }

    private func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

    private func fill(_ value: UInt8, _ count: Int = 32) -> Data { Data(repeating: value, count: count) }

    private func number(_ object: Object, _ key: String) -> UInt64 { (object[key] as! NSNumber).uint64Value }

    private func text(_ object: Object, _ key: String) -> String { object[key] as! String }

    private var vectors: Object = [:]
    private var interop: Object = [:]
    private var pid = ""
    private var aliceSeed = Data()
    private var bobSeed = Data()
    private var alice: FfiWalletKeys!
    private var bob: FfiWalletKeys!
    private var wsolId = Data()
    private var rho0 = Data()
    private var amount0: UInt64 = 0
    private var cm0 = Data()

    private let constants = audrenProtocolConstants()
    private let sol = FfiAsset(mintBytes: Data(repeating: 0, count: 32), decimals: 9)
    private let wsol = FfiAsset(
        mintBytes: ConformanceTests.bytes("069b8857feab8184fb687f634618c035dac439dc1aeb3b5598a0f00000000001"), decimals: 9
    )

    override func setUpWithError() throws {
        let file = URL(fileURLWithPath: #filePath).appendingPathComponent("../../../../../spec/test-vectors.json").standardizedFileURL
        vectors = try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as! Object
        interop = vectors["interop"] as! Object
        pid = text(vectors, "program_id")
        let wallets = vectors["wallets"] as! Object
        aliceSeed = bytes(text(wallets["alice"] as! Object, "master_seed_hex"))
        bobSeed = bytes(text(wallets["bob"] as! Object, "master_seed_hex"))
        alice = try audrenWalletFromSeed(masterSeed: aliceSeed)
        bob = try audrenWalletFromSeed(masterSeed: bobSeed)
        wsolId = try audrenDeriveAssetId(asset: wsol)
        let poseidon = vectors["poseidon2_kb"] as! Object
        rho0 = bytes(text(poseidon, "rho0_hex"))
        amount0 = number(poseidon, "amount0")
        cm0 = try audrenHashNote(ownerPk: alice.ownerPk, rho: rho0, amount: amount0, assetId: wsolId)
    }

    /// `AssetVault` account of a token.
    private func assetVault(_ asset: FfiAsset) throws -> Data {
        var d = Data(repeating: 0, count: 288)
        d.replaceSubrange(0..<8, with: Data("AUDRVLT2".utf8))
        d.replaceSubrange(12..<20, with: try audrenDeriveAssetId(asset: asset))
        d[20] = asset.mintBytes == fill(0) ? 0 : 1
        d[21] = asset.decimals
        d[27] = asset.attempt
        d.replaceSubrange(32..<64, with: asset.mintBytes)
        return d
    }

    /// `LeafPage` account whose first note is `commitment`.
    private func leafPage(_ commitment: Data) -> Data {
        var d = Data(repeating: 0, count: 8_256)
        d.replaceSubrange(0..<8, with: Data("AUDRLFP2".utf8))
        d[16] = 1
        d.replaceSubrange(64..<96, with: commitment)
        return d
    }

    func testWalletsAndHashes() throws {
        XCTAssertEqual(constants.protocolVersion, 2)
        XCTAssertEqual(constants.merkleDepth4ary, 11)
        XCTAssertEqual(constants.epochCapacity, 889_192_448)
        XCTAssertEqual(constants.imtDepth, 30)
        XCTAssertEqual(constants.imtShards, 64)
        XCTAssertEqual(constants.cardMaxTaps, 1024)

        let wallets = vectors["wallets"] as! Object
        for (wallet, name) in [(alice!, "alice"), (bob!, "bob")] {
            let vector = wallets[name] as! Object
            XCTAssertEqual(hex(wallet.nk), text(vector, "nk_hex"))
            XCTAssertEqual(hex(wallet.ownerPk), text(vector, "owner_pk_hex"))
            XCTAssertEqual(hex(wallet.xwingPk), text(vector, "xwing_pk_hex"))
            XCTAssertEqual(hex(wallet.keyId), text(vector, "key_id_hex"))
            XCTAssertEqual(wallet.fullAddress, text(vector, "full_address"))
            XCTAssertEqual(wallet.ivkBech32, text(vector, "ivk_bech32"))
        }
        let aliceVector = wallets["alice"] as! Object
        // The wallet record carries no spend authority; the spend key only leaves through its dedicated export.
        let spendKey = try audrenExportSpendKey(masterSeed: aliceSeed)
        XCTAssertEqual(hex(spendKey), text(aliceVector, "spend_sk_hex"))
        XCTAssertEqual(try audrenHashPk(spendSk: spendKey, nk: alice.nk), alice.ownerPk)
        // What `print`, string interpolation and `dump` show holds no key.
        for printed in ["\(alice!)", String(describing: alice!), String(reflecting: alice!)] {
            XCTAssertTrue(printed.contains("<REDACTED>"))
            XCTAssertFalse(printed.contains(alice.ivkBech32))
        }

        // The text form of the viewing key carries a proof, which is checked when somebody presents it.
        let viewingKey = try audrenExportFvk(masterSeed: aliceSeed)
        XCTAssertEqual(viewingKey, text(aliceVector, "fvk_bech32"))
        XCTAssertEqual(try audrenDecodeFvk(encoded: viewingKey), alice.fvk)
        XCTAssertThrowsError(try audrenDecodeFvk(encoded: String(viewingKey.dropLast())))

        let poseidon = vectors["poseidon2_kb"] as! Object
        XCTAssertEqual(hex(cm0), text(poseidon, "cm0_hex"))
        let nf0 = try audrenHashNullifier(nk: alice.nk, rho: rho0, globalPos: 0)
        XCTAssertEqual(hex(nf0), text(poseidon, "nf0_pos0_hex"))
        let assetIds = interop["asset_ids"] as! [Object]
        XCTAssertEqual(hex(try audrenDeriveAssetId(asset: sol)), text(assetIds[0], "asset_id_hex"))
        XCTAssertEqual(hex(wsolId), text(assetIds[1], "asset_id_hex"))
        for vector in assetIds[2...] {
            let asset = FfiAsset(
                mintBytes: fill(1), decimals: UInt8(number(vector, "decimals")), attempt: UInt8(number(vector, "attempt"))
            )
            XCTAssertEqual(hex(try audrenDeriveAssetId(asset: asset)), text(vector, "asset_id_hex"))
        }

        let pdas = vectors["pdas"] as! Object
        func address(_ name: String) -> String { text(pdas[name] as! Object, "address") }
        let bobOwner = text(wallets["bob"] as! Object, "dir_owner")
        let escrowSalt = bytes(text(vectors["self_backup_and_defi"] as! Object, "escrow_salt_hex"))
        XCTAssertEqual(try audrenPdaPoolConfig(programId: pid, epoch: 0).address, address("pool_config_0"))
        XCTAssertEqual(try audrenPdaMaspPool(programId: pid, epoch: 0).address, address("masp_pool_0"))
        XCTAssertEqual(try audrenPdaAssetVault(programId: pid, epoch: 0, assetId: wsolId).address, address("asset_vault_wsol"))
        XCTAssertEqual(try audrenPdaLeafPage(programId: pid, epoch: 0, pageId: 0).address, address("leaf_page_0"))
        XCTAssertEqual(try audrenPdaNfPage(programId: pid, epoch: 0, pageId: 0).address, address("nf_page_0"))
        XCTAssertEqual(try audrenPdaMemoPage(programId: pid, epoch: 0, pageId: 0).address, address("memo_page_0"))
        XCTAssertEqual(try audrenPdaCtPage(programId: pid, epoch: 0, pageId: 0).address, address("ct_page_0"))
        XCTAssertEqual(try audrenPdaProofState(programId: pid, payer: bobOwner, nonce: 42).address, address("proof_state_42"))
        XCTAssertEqual(
            try audrenPdaEscrowAuth(programId: pid, epoch: 0, nf1: nf0, escrowSalt: escrowSalt).address, address("escrow_auth_nf0")
        )
    }

    private func recipientCode(_ call: () throws -> Void) -> String? {
        do {
            try call()
        } catch AudrenFfiError.Recipient(let code, _) {
            return code
        } catch {
            XCTFail("expected a Recipient error, got \(error)")
        }
        return nil
    }

    func testRecipients() throws {
        let expected = interop["receiving_keys"] as! Object
        let wallet = try audrenWalletFromSeed(masterSeed: fill(1))
        let keys = FfiReceivingKeys(ownerPk: wallet.ownerPk, xwingPk: wallet.xwingPk)
        let bobKeys = FfiReceivingKeys(ownerPk: bob.ownerPk, xwingPk: bob.xwingPk)
        let owner = text(expected, "solana_owner")
        let signature = bytes(text(expected, "directory_signature_hex"))
        XCTAssertEqual(
            try audrenDirectoryText(solanaOwner: owner, programId: pid, cluster: "mainnet-beta", keys: keys),
            text(expected, "directory_text_mainnet")
        )
        func signed(_ cluster: String, _ keys: FfiReceivingKeys) throws -> Bool {
            try audrenVerifyDirectorySignature(solanaOwner: owner, programId: pid, cluster: cluster, keys: keys, signature64: signature)
        }
        XCTAssertTrue(try signed("mainnet-beta", keys))
        XCTAssertFalse(try signed("devnet", keys))
        XCTAssertFalse(try signed("mainnet-beta", bobKeys))
        let short = try audrenEncodeCompactAddress(keyId: wallet.keyId, solanaOwner: owner)
        XCTAssertEqual(short, text(expected, "aud1"))
        XCTAssertEqual(try audrenDecodeCompactAddress(addr: short).solanaOwner, owner)

        // The directory entry as the program stores it.
        let pda = try audrenPdaStealthDir(programId: pid, owner: owner)
        XCTAssertEqual(try audrenRecipientDirectoryEntry(recipient: owner, programId: pid), pda.address)
        func entry(_ keys: FfiReceivingKeys) -> FfiAccount {
            var d = Data(repeating: 0, count: 1_360)
            d.replaceSubrange(0..<8, with: Data("AUDRSDR2".utf8))
            // Public key of the Ed25519 seed `fill(3)`.
            d.replaceSubrange(8..<40, with: bytes("ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1"))
            d.replaceSubrange(40..<72, with: keys.ownerPk)
            d[72] = 3 // active, X-Wing keys
            d[73] = pda.bump
            d.replaceSubrange(80..<144, with: signature)
            d.replaceSubrange(144..<1_360, with: keys.xwingPk)
            return FfiAccount(owner: pid, data: d)
        }
        func lookup(_ recipient: String, _ entry: FfiAccount? = nil) throws -> FfiReceivingKeys {
            try audrenRecipientKeys(recipient: recipient, programId: pid, cluster: "mainnet-beta", entry: entry)
        }
        for recipient in [owner, short] {
            XCTAssertEqual(try lookup(recipient, entry(keys)), keys)
            // An RPC endpoint that answers with the keys of somebody else.
            XCTAssertEqual(recipientCode { _ = try lookup(recipient, entry(bobKeys)) }, "KeysNotGenuine")
            XCTAssertEqual(recipientCode { _ = try lookup(recipient) }, "NotRegistered")
        }
        // The long address holds the keys, so there is nothing to read.
        XCTAssertNil(try audrenRecipientDirectoryEntry(recipient: wallet.fullAddress, programId: pid))
        XCTAssertEqual(try lookup(wallet.fullAddress), keys)
        XCTAssertEqual(recipientCode { _ = try audrenRecipientDirectoryEntry(recipient: wallet.ivkBech32, programId: pid) }, "ViewingKey")
    }

    func testPaymentsAndBackups() throws {
        let xwing = vectors["xwing_and_channels"] as! Object
        let mail = bytes(text(xwing, "mail_1166_hex"))
        let received = try audrenXwingReceive(bobMasterSeed: bobSeed, mail1166: mail, onChainCommitment: bytes(text(xwing, "cm_hex")))
        XCTAssertEqual(received.amount, number(xwing, "amount"))
        XCTAssertEqual(hex(received.invRef), text(xwing, "inv_ref_hex"))
        // A mail only opens against the on-chain commitment it was paid into.
        XCTAssertThrowsError(try audrenXwingReceive(bobMasterSeed: bobSeed, mail1166: mail, onChainCommitment: cm0))

        // Every payment has its own keys.
        func send() throws -> FfiFirstContact {
            try audrenSendFirstContact(
                masterSeed: aliceSeed, programId: pid, cluster: "mainnet-beta", epoch: 0,
                recipient: FfiReceivingKeys(ownerPk: bob.ownerPk, xwingPk: bob.xwingPk), amount: 5_000, assetId: wsolId,
                invRef11: Data("INV-2026-01".utf8)
            )
        }
        let (first, second) = (try send(), try send())
        XCTAssertNotEqual(first.mail1166, second.mail1166)
        XCTAssertNotEqual(first.salt11, second.salt11)
        let opened = try audrenXwingReceive(bobMasterSeed: bobSeed, mail1166: first.mail1166, onChainCommitment: first.commitment)
        XCTAssertEqual(audrenInvRefText(invRef: opened.invRef), "INV-2026-01")
        XCTAssertTrue("\(first)".contains("<REDACTED>"))

        // The salt travels in the backup of the change note, so the seed alone finds the payment again.
        let change = try audrenSelfBackupSeal(fvk: alice.fvk, amount: 700, assetId: wsolId, invRef11: first.salt11)
        XCTAssertEqual(
            try audrenSelfBackupOpen(fvk: alice.fvk, viewTag: change.viewTag, memo55: change.memo55, onChainCommitment: change.commitment)
                .invRef,
            first.salt11
        )

        let backup = vectors["self_backup_and_defi"] as! Object
        let sealed = try audrenSelfBackupSeal(
            fvk: alice.fvk, amount: amount0, assetId: wsolId, invRef11: bytes(text(backup, "sb_inv_ref_hex")),
            nonce12: bytes(text(backup, "sb_nonce_hex"))
        )
        XCTAssertEqual(hex(sealed.memo55), text(backup, "sb_memo55_hex"))

        let swap = try audrenDeriveDefiEphemeral(masterSeed: aliceSeed, defiNonce12: bytes(text(backup, "defi_nonce_hex")))
        XCTAssertEqual(hex(swap.recBundle146), text(backup, "defi_rec_146_hex"))
        XCTAssertEqual(hex(swap.escrowSalt), text(backup, "escrow_salt_hex"))
        XCTAssertEqual(hex(swap.cancelKey), text(backup, "cancel_key_hex"))
        XCTAssertEqual(hex(swap.cancelHash), text(backup, "cancel_hash_hex"))

        let linkVector = interop["claim_link"] as! Object
        let link = try audrenCreateSenderBearerLink(
            masterSeed: fill(1), programId: pid, cluster: "mainnet-beta", epoch: 0, linkIndex: 0, asset: sol
        )
        XCTAssertEqual(link.link, text(linkVector, "link"))
        XCTAssertEqual(hex(link.bearerSeed), text(linkVector, "bearer_seed_hex"))
        // The link is funded with a sealed memo, not with the record's own `rho`, which nobody can find.
        let solId = try audrenDeriveAssetId(asset: sol)
        let funding = try audrenSealBearerFundingMemo(bearerSeed: link.bearerSeed, amount: 500, assetId: solId)
        XCTAssertNotEqual(funding.rho, link.rho)
        XCTAssertEqual(funding.commitment, try audrenHashNote(ownerPk: link.ownerPk, rho: funding.rho, amount: 500, assetId: solId))
        XCTAssertThrowsError(try audrenSealBearerFundingMemo(bearerSeed: link.bearerSeed, amount: 0, assetId: solId))
        // Whoever has the link has the money: no record that holds one prints it.
        let discovered = FfiDiscoveredBearerLink(
            linkIndex: 0, status: "claimable", link: link.link, bearerSeed: link.bearerSeed, allNotes: [], unspentNotes: []
        )
        let scan = FfiSenderBearerScanResult(links: [discovered], nextUnusedIndex: 1)
        for printed in ["\(link)", String(reflecting: link), "\(discovered)", "\(scan)", String(reflecting: scan), "\([discovered])"] {
            XCTAssertFalse(printed.contains(link.link), printed)
            XCTAssertTrue(printed.contains("<REDACTED>"), printed)
        }
    }

    func testSpendingCards() throws {
        let vector = vectors["spending_card"] as! Object
        let terms = FfiCardTerms(
            programId: pid, cluster: text(vector, "cluster"), assetKind: 1, mintBytes: wsol.mintBytes,
            reclaimDest: text(vector, "reclaim_dest"), inactivitySlots: number(vector, "inactivity_slots")
        )
        let cardNumber = number(vector, "card_number")
        let card = try audrenCardDerive(masterSeed: aliceSeed, terms: terms, cardNumber: cardNumber)
        XCTAssertEqual(hex(card.cardId), text(vector, "card_id_hex"))
        XCTAssertEqual(hex(card.wotsRoot), text(vector, "wots_root_hex"))
        XCTAssertEqual(hex(card.hint), text(vector, "hint_hex"))
        XCTAssertEqual(hex(card.configHash), text(vector, "config_hash_hex"))
        XCTAssertEqual(card.cardPda, text(vector, "card_pda"))
        XCTAssertEqual(card.cardAta, text(vector, "card_ata"))
        var onDevnet = terms
        onDevnet.cluster = "devnet"
        XCTAssertNotEqual(try audrenCardDerive(masterSeed: aliceSeed, terms: onDevnet, cardNumber: cardNumber).cardId, card.cardId)
        XCTAssertNotEqual(
            try audrenCardDerive(masterSeed: aliceSeed, terms: terms).cardNumber,
            try audrenCardDerive(masterSeed: aliceSeed, terms: terms).cardNumber
        )

        // Signing is deterministic for each payment, and a leaf below the stored counter signs nothing.
        func tap(_ leaf: UInt16, _ amount: UInt64) -> FfiCardTap {
            FfiCardTap(leafIdx: leaf, recipient: text(vector, "merchant_ata"), amount: amount, expirySlot: 10_000)
        }
        func sign(_ storedNextTap: UInt16, _ tap: FfiCardTap) throws -> Data {
            try audrenCardSignTap(masterSeed: aliceSeed, cardNumber: cardNumber, terms: terms, persistedNextTap: storedNextTap, tap: tap)
        }
        func verify(_ tap: FfiCardTap, _ proof: Data) throws -> Bool {
            try audrenCardVerifyTap(cardId: card.cardId, configHash: card.configHash, wotsRoot: card.wotsRoot, tap: tap, proof896: proof)
        }
        let proof = try sign(0, tap(0, 5_000_000))
        XCTAssertEqual(hex(proof), text(vector, "pay_tap0_proof_896_hex"))
        XCTAssertTrue(try verify(tap(0, 5_000_000), proof))
        XCTAssertFalse(try verify(tap(0, 5_000_001), proof))
        for amount: UInt64 in [5_000_000, 6_000_000] {
            XCTAssertThrowsError(try sign(1, tap(0, amount))) { error in
                guard case AudrenFfiError.StateError = error else { return XCTFail("expected StateError, got \(error)") }
            }
        }
        XCTAssertNoThrow(try sign(1, tap(1, 6_000_000)))

        // A fee to an account, and a payment that only one payer may submit. The program refuses both at once, so that is not
        // signed: it would use up the leaf for nothing.
        var withFee = tap(1, 5)
        withFee.relayer = terms.reclaimDest
        withFee.fee = 1
        XCTAssertTrue(try verify(withFee, try sign(1, withFee)))
        var bound = tap(1, 5)
        bound.relayer = pid
        bound.flags = 2
        XCTAssertTrue(try verify(bound, try sign(1, bound)))
        func refused(_ sign: @autoclosure () throws -> Data, line: UInt = #line) {
            XCTAssertThrowsError(try sign(), line: line) { error in
                guard case AudrenFfiError.InvalidInput = error else { return XCTFail("expected InvalidInput, got \(error)", line: line) }
            }
        }
        withFee.flags = 2
        refused(try sign(1, withFee))
        let rand16 = vectors["card_signing_rand16"] as! [String: [String: String]]
        let r = rand16["tap"]!
        let vectorTap = FfiCardTap(
            leafIdx: UInt16(r["leaf_idx"]!)!, recipient: r["recipient"]!, amount: UInt64(r["amount"]!)!, expirySlot: UInt64(r["expiry_slot"]!)!,
            relayer: r["relayer"]!, fee: UInt64(r["fee"]!)!, flags: UInt8(r["flags"]!)!
        )
        refused(try sign(0, vectorTap))
        let s = rand16["swap"]!
        var swap = FfiCardSwap(
            leafIdx: UInt16(s["leaf_idx"]!)!, dstAta: s["dst_ata"]!, routerProg: s["router_prog"]!, maxIn: UInt64(s["max_in"]!)!,
            minOut: UInt64(s["min_out"]!)!, routerIxHash: bytes(s["router_ix_hash_hex"]!), routerAccsHash: bytes(s["router_accs_hash_hex"]!),
            expirySlot: UInt64(s["expiry_slot"]!)!, boundPayer: s["bound_payer"]!, flags: UInt8(s["flags"]!)!
        )
        func signSwap() throws -> Data {
            try audrenCardSignSwap(masterSeed: aliceSeed, cardNumber: cardNumber, terms: terms, persistedNextTap: 0, swap: swap)
        }
        refused(try signSwap())
        swap.flags = 2
        let swapProof = try signSwap()
        XCTAssertTrue(try audrenCardVerifySwap(
            cardId: card.cardId, configHash: card.configHash, wotsRoot: card.wotsRoot, swap: swap, proof896: swapProof
        ))

        // The seed finds the Card among all accounts, and what it finds is enough to close it.
        func account(_ wotsRoot: Data) -> Data {
            var d = Data(repeating: 0, count: Int(constants.cardAccountSize))
            d.replaceSubrange(0..<8, with: Data("AUDRCRD2".utf8))
            d.replaceSubrange(8..<40, with: card.cardId)
            d.replaceSubrange(40..<72, with: wotsRoot)
            d[72] = 1
            d[73] = 9
            d[76] = 3
            d.replaceSubrange(80..<112, with: wsol.mintBytes)
            d.replaceSubrange(144..<176, with: card.recoveryRoot)
            d.replaceSubrange(176..<208, with: fill(0x55)) // `reclaim_dest` of the vector
            d[208] = UInt8(terms.inactivitySlots)
            d.replaceSubrange(256..<288, with: card.configHash)
            d.replaceSubrange(288..<304, with: card.hint)
            return d
        }
        func find(_ cluster: String, _ accounts: [Data]) throws -> [FfiFoundCard] {
            try audrenFindSpendingCards(masterSeed: aliceSeed, programId: pid, cluster: cluster, cardAccounts: accounts)
        }
        let found = try find(terms.cluster, [account(fill(0x66)), account(card.wotsRoot)])
        XCTAssertEqual(found.count, 1)
        XCTAssertEqual(found[0].card, card)
        XCTAssertEqual(found[0].accountNextTap, 3)
        XCTAssertTrue(try find("devnet", [account(card.wotsRoot)]).isEmpty)
        let reclaim = try audrenCardSignReclaim(masterSeed: aliceSeed, cardNumber: found[0].card.cardNumber, terms: found[0].card.terms)
        XCTAssertEqual(hex(reclaim), text(vector, "reclaim_sig_576_hex"))
        XCTAssertTrue(try audrenCardVerifyReclaim(
            cardId: card.cardId, configHash: card.configHash, recoveryRoot: card.recoveryRoot, reclaimDest: terms.reclaimDest, sig576: reclaim
        ))
    }

    func testWhatBecameOfACardPayment() {
        let statuses = [nil, 7, 8, 9].map { audrenCardTapStatus(accountNextTap: $0, leafIdx: 7) }
        XCTAssertEqual(statuses, [.unknown, .notLanded, .landed, .unknown])
    }

    func testEverySpellingOfAClusterGivesTheSameKeys() throws {
        let aliases = vectors["cluster_aliases"] as! [[String: String]]
        XCTAssertGreaterThan(aliases.count, 10)
        func link(_ cluster: String) throws -> String {
            try audrenCreateSenderBearerLink(
                masterSeed: aliceSeed, programId: pid, cluster: cluster, epoch: 0, linkIndex: 0, asset: sol
            ).link
        }
        for alias in aliases {
            let (input, canonical) = (alias["input"]!, alias["canonical"]!)
            XCTAssertEqual(audrenCanonicalClusterName(cluster: input), canonical)
            XCTAssertEqual(try link(input), try link(canonical), input)
        }
    }

    func testSwapTickets() throws {
        let keys = try audrenDeriveDefiEphemeral(masterSeed: aliceSeed)
        func ticket(_ epoch: UInt8, _ nf1: Data) -> Data {
            var d = Data(repeating: 0, count: Int(constants.defiTicketSize))
            d.replaceSubrange(0..<8, with: Data("AUDRTKT2".utf8))
            d[8] = epoch
            d[32] = 42
            d.replaceSubrange(56..<88, with: nf1)
            d.replaceSubrange(344..<356, with: keys.defiNonce)
            d.replaceSubrange(480..<512, with: keys.escrowSalt)
            d.replaceSubrange(512..<544, with: keys.cancelHash)
            return d
        }
        let own = fill(0xAA)
        let found = try audrenMatchDefiTickets(
            programId: pid, epoch: 0, ticketAccounts: [ticket(0, fill(0xBB)), ticket(1, own), Data(), ticket(0, own)], ownNullifiers: [own]
        )
        XCTAssertEqual(found.count, 1)
        XCTAssertEqual(found[0].ticket.epoch, 0, "a ticket of another epoch never matches")
        XCTAssertEqual(found[0].ticket.expirySlot, 42)
        XCTAssertEqual(found[0].ticketPda, try audrenPdaDefiTicket(programId: pid, epoch: 0, nf1: own).address)
        XCTAssertEqual(
            found[0].escrowAuthPda, try audrenPdaEscrowAuth(programId: pid, epoch: 0, nf1: own, escrowSalt: keys.escrowSalt).address
        )
        // The seed and the ticket give the key that cancels the swap.
        XCTAssertEqual(try audrenDeriveDefiEphemeral(masterSeed: aliceSeed, defiNonce12: found[0].ticket.defiNonce).cancelKey, keys.cancelKey)
        XCTAssertThrowsError(try audrenParseDefiTicket(ticketAccountData: Data()), "an address that only holds lamports is not a ticket")
        // A ledger read reports its cause by error case, never by message text.
        XCTAssertThrowsError(try audrenPlanLedgerFetch(poolData: Data(), cfgData: Data())) { error in
            guard case AudrenFfiError.MalformedAccount = error else { return XCTFail("expected MalformedAccount, got \(error)") }
        }
    }

    func testProofPermissionTerms() throws {
        // A relying party states three values (token, minimum, its own name); every other term defaults to the strict one. A
        // grant that differs is refused by code before the proof is read.
        let snapshot = FfiPermissionSnapshot(slot: 1, epoch: 0, forestSeq: 0, forestHash: fill(0), imtShards: [])
        let grant = FfiPermissionGrant(
            grantId: fill(9), cluster: "mainnet-beta", programId: pid, epoch: 0, recipient: "desk.example", purpose: "Eligibility",
            asset: sol, minAmount: 1_000, validFromSec: 0, validUntilSec: nil, cadenceSec: 0, maxUses: nil, proofTtlSec: 300,
            historicalSnapshot: nil, singleUse: true, revokedAtSec: nil
        )
        let issued = FfiPermissionRequestTerms(requestNonce: fill(8), periodIndex: 0, issuedAtSec: 0, notBeforeSec: 0, expiresAtSec: 300)
        let placeholder = FfiMode3Presentation(
            request: FfiPermissionRequest(
                grantId: fill(9), requestNonce: fill(8), periodIndex: 0, issuedAtSec: 0, notBeforeSec: 0, expiresAtSec: 300, snapshot: snapshot
            ),
            proof: FfiMode3Proof(
                suiteId: 0, programId: pid, epoch: 0, expiresAtSlot: 0, verifierId: Data(), scopeId: 1, proof: Data(),
                nf1: Data(), nf2: nil, cmSurplus: Data(), imtShard1: 0, imtNextIdx1: 0, imtWitness1: Data(),
                imtShard2: nil, imtNextIdx2: nil, imtWitness2: nil, threshold: 0, assetId: Data(), challenge: Data()
            )
        )
        let desk = FfiGrantExpectations(asset: sol, minAmount: 1_000, recipient: "desk.example")
        func code(_ grant: FfiPermissionGrant, _ desk: FfiGrantExpectations) throws -> String? {
            try audrenVerifyMode3Presentation(
                expectations: desk, grant: grant, issuedTerms: issued, presentation: placeholder,
                poolData: Data(), imtShards: [], assetVaultData: Data(), scopeId: nil, nowSec: 1, currentSlot: 1
            ).code
        }
        func offered(_ change: (inout FfiPermissionGrant) -> Void) throws -> String? {
            var changed = grant
            change(&changed)
            return try code(changed, desk)
        }
        func required(_ change: (inout FfiGrantExpectations) -> Void) throws -> String? {
            var changed = desk
            change(&changed)
            return try code(grant, changed)
        }
        XCTAssertEqual(try offered { $0.cluster = "devnet" }, "ClusterMismatch")
        XCTAssertEqual(try offered { $0.minAmount = 999 }, "MinAmountMismatch")
        XCTAssertEqual(try offered { $0.asset.decimals = 6 }, "MintMismatch")
        XCTAssertEqual(try offered { $0.proofTtlSec = 3_601 }, "TermsMismatch")
        XCTAssertEqual(try offered { $0.singleUse = false }, "TermsMismatch")
        XCTAssertEqual(try offered { $0.historicalSnapshot = snapshot }, "HistoricalSnapshotUntrusted")
        XCTAssertEqual(try required { $0.recipient = "rival.example" }, "RecipientMismatch")
        XCTAssertEqual(try required { $0.programId = "11111111111111111111111111111111" }, "ProgramMismatch")
        // A grant that meets every term gets past them; the placeholder proof is then refused as input.
        XCTAssertThrowsError(try code(grant, desk)) { error in
            guard case AudrenFfiError.InvalidInput = error else { return XCTFail("expected InvalidInput, got \(error)") }
        }
    }

    func testRoutes() throws {
        // Hashed with the flags the program sees: one account listed writable once and read-only twice is writable everywhere, the
        // authority is read-only, and an account the transaction marks writable is writable. The System Program is read-only
        // even when a route lists it writable: Solana never lets a transaction write it.
        let wsol = "So11111111111111111111111111111111111111112"
        let usdc = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
        let listed = [
            FfiRouterAccount(pubkey: wsol, isWritable: true), FfiRouterAccount(pubkey: wsol, isWritable: false),
            FfiRouterAccount(pubkey: pid, isWritable: true), FfiRouterAccount(pubkey: wsol, isWritable: false),
            FfiRouterAccount(pubkey: usdc, isWritable: false),
            FfiRouterAccount(pubkey: "11111111111111111111111111111111", isWritable: true),
        ]
        func hashed(_ accounts: [FfiRouterAccount], _ outerWritable: [String]) throws -> FfiRouterSpec {
            try audrenHashRouterSpec(routerIxData: Data("route".utf8), routerAccounts: accounts, outerWritable: outerWritable, authority: pid)
        }
        let spec = try hashed(listed, [usdc])
        XCTAssertEqual(spec.accounts.map { $0.isWritable }, [true, true, false, true, true, false])
        XCTAssertEqual(spec.accounts.map { $0.pubkey }, listed.map { $0.pubkey })
        XCTAssertEqual(hex(spec.routerAccsHash), "c59e64c662b6ec84fc07de1bdb96bb174ac95089674d01a06573c7463be53d2d")
        XCTAssertEqual(hex(spec.routerIxHash), "8a84e406c08ac9594f47222406598f7598e15c55f8044b04813e28c9dee70976")
        XCTAssertEqual(try hashed(spec.accounts, []).routerAccsHash, spec.routerAccsHash)
    }

    func testReceiptsAndViewKeys() throws {
        let vector = interop["payment_receipt"] as! Object
        let token = FfiAsset(mintBytes: fill(1), decimals: 6, attempt: 1)
        let owner = try audrenWalletFromSeed(masterSeed: fill(1)).ownerPk
        let amount = UInt64(text(vector, "amount"))!
        let key = try audrenEncodeTxViewKey(
            cluster: "mainnet-beta", programId: pid, epoch: 0, globalPos: 7, amount: amount, asset: token, ownerPk: owner,
            rho: bytes(text(vector, "rho_hex")), invRef: Data("INV-2026-01".utf8), txSignature: nil
        )
        XCTAssertEqual(key, text(vector, "audtx1"))
        let decoded = try audrenDecodeTxViewKey(encoded: key)
        XCTAssertEqual(decoded.cluster, "mainnet-beta")
        XCTAssertEqual(decoded.amount, amount)
        XCTAssertEqual(decoded.asset, token)
        XCTAssertEqual(audrenInvRefText(invRef: decoded.invRef), "INV-2026-01")
        XCTAssertEqual(audrenInvRefText(invRef: Data("INV\u{202E}-1\n".utf8)), "INV-1")

        // Checked against the page the note is on. The verifier names the program and the cluster it read from.
        let customPid = "H5hM4fqRjygvCYXnp6dgFLgZ6o4uJ8Q9z7dAsTfapHmF"
        let devnetKey = try audrenEncodeTxViewKey(
            cluster: "devnet", programId: customPid, epoch: 0, globalPos: 0, amount: 500, asset: sol, ownerPk: alice.ownerPk, rho: rho0,
            invRef: Data("INV-Q4-01".utf8), txSignature: fill(0x55, 64)
        )
        let page = leafPage(try audrenDecodeTxViewKey(encoded: devnetKey).commitment)
        func accepted(_ vault: Data, _ program: String?, _ cluster: String?) throws -> Bool {
            try audrenVerifyTxViewKeyLeafPage(
                encoded: devnetKey, leafPageData: page, assetVaultData: vault, expectedProgramId: program, expectedCluster: cluster
            )
        }
        XCTAssertTrue(try accepted(assetVault(sol), customPid, "devnet"))
        XCTAssertFalse(try accepted(assetVault(sol), customPid, nil), "the default is mainnet-beta")
        XCTAssertFalse(try accepted(assetVault(sol), nil, "devnet"), "another program must be named")
        XCTAssertFalse(try accepted(Data(), customPid, "devnet"), "without its vault a token is unknown")

        // A receipt that adds up is not a payment. The note on the chain is.
        let receipt = FfiPaymentReceiptInput(
            epoch: 0, globalPos: 0, ownerPk: alice.ownerPk, rho: rho0, amount: amount0, asset: wsol, invRef11: Data(), commitment: cm0
        )
        var made = receipt
        made.amount = 9_000_000_000_000
        made.commitment = try audrenHashNote(ownerPk: alice.ownerPk, rho: rho0, amount: made.amount, assetId: wsolId)
        func paid(_ receipt: FfiPaymentReceiptInput, _ page: Data, _ vault: Data) throws -> Bool {
            try audrenVerifyPaymentReceipt(receipt: receipt, leafPageData: page, assetVaultData: vault)
        }
        XCTAssertTrue(try audrenPaymentReceiptIsPreimageConsistent(receipt: made))
        XCTAssertFalse(try paid(made, leafPage(cm0), assetVault(wsol)))
        XCTAssertTrue(try paid(receipt, leafPage(cm0), assetVault(wsol)))
        XCTAssertFalse(try paid(receipt, Data(), assetVault(wsol)))
        XCTAssertFalse(try paid(receipt, leafPage(cm0), assetVault(token)))
        XCTAssertFalse(try paid(receipt, leafPage(cm0), Data()))
        XCTAssertTrue("\(receipt)".contains("<REDACTED>"))

        // Which token an id is, according to the pool.
        let tokenId = try audrenDeriveAssetId(asset: token)
        XCTAssertEqual(try audrenAssetOfVault(assetVaultData: assetVault(token), epoch: 0, assetId: tokenId), token)
        XCTAssertNil(try audrenAssetOfVault(assetVaultData: assetVault(token), epoch: 0, assetId: wsolId))
        XCTAssertNil(try audrenAssetOfVault(assetVaultData: Data(), epoch: 0, assetId: wsolId))
    }
}
