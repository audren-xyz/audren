import AudrenSDK
import Foundation
import XCTest

// The examples of `README.md`, compiled. `testReadmeShowsThisCode` fails when the two differ.

func shouldReadAgain(_ error: Error, poolAtRead: Data, poolNow: Data, cfgAtRead: Data, cfgNow: Data, attempt: Int) -> Bool {
    guard attempt < 4, poolNow != poolAtRead || cfgNow != cfgAtRead else { return false }
    switch error {
    case AudrenFfiError.InconsistentSnapshot, AudrenFfiError.StaleSnapshot, AudrenFfiError.MalformedAccount: return true
    default: return false
    }
}

final class ReadmeTests: XCTestCase {
    private let programId = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt"
    private let seed = Data(repeating: 1, count: 32)

    func testPayingSomebody() async throws {
        func readAccount(_: String) async throws -> FfiAccount? { nil }
        let recipient = try audrenWalletFromSeed(masterSeed: Data(repeating: 2, count: 32)).fullAddress
        let amount: UInt64 = 5_000
        let assetId = try audrenDeriveAssetId(asset: FfiAsset(mintBytes: Data(repeating: 0, count: 32), decimals: 9))

        var entry: FfiAccount? = nil
        if let address = try audrenRecipientDirectoryEntry(recipient: recipient, programId: programId) {
            entry = try await readAccount(address)  // nil when there is no such account
        }
        let keys = try audrenRecipientKeys(recipient: recipient, programId: programId, cluster: "mainnet-beta", entry: entry)
        let payment = try audrenSendFirstContact(
            masterSeed: seed, programId: programId, cluster: "mainnet-beta", epoch: 0, recipient: keys, amount: amount, assetId: assetId)

        XCTAssertEqual(payment.commitment, try audrenHashNote(ownerPk: keys.ownerPk, rho: payment.rho, amount: amount, assetId: assetId))
    }

    func testSpendingCard() throws {
        let terms = FfiCardTerms(
            programId: programId, cluster: "mainnet", assetKind: 0, mintBytes: Data(repeating: 0, count: 32),
            reclaimDest: programId, inactivitySlots: 0)
        let (storedNextTap, shop, currentSlot): (UInt16, String, UInt64) = (3, programId, 1_000)

        let card = try audrenCardDerive(masterSeed: seed, terms: terms)  // a new Card
        let proof = try audrenCardSignTap(
            masterSeed: seed, cardNumber: card.cardNumber, terms: terms, persistedNextTap: storedNextTap,
            tap: FfiCardTap(leafIdx: storedNextTap, recipient: shop, amount: 5_000_000, expirySlot: currentSlot + 150))

        XCTAssertEqual(proof.count, 896)
    }

    func testTermsOfAProofOfHoldings() {
        let terms = FfiGrantExpectations(
            asset: FfiAsset(mintBytes: Data(repeating: 0, count: 32), decimals: 9), minAmount: 1_000_000_000, recipient: "desk.example")

        XCTAssertNil(terms.programId)
    }

    func testReadingAgain() {
        let (old, new) = (Data([1]), Data([2]))
        func again(_ error: Error, poolNow: Data, attempt: Int = 0) -> Bool {
            shouldReadAgain(error, poolAtRead: old, poolNow: poolNow, cfgAtRead: old, cfgNow: old, attempt: attempt)
        }
        let moved = AudrenFfiError.InconsistentSnapshot(reason: "")
        XCTAssertTrue(again(moved, poolNow: new))
        XCTAssertFalse(again(moved, poolNow: old))
        XCTAssertFalse(again(moved, poolNow: new, attempt: 4))
        XCTAssertFalse(again(AudrenFfiError.InvalidInput(reason: ""), poolNow: new))
    }

    func testReadmeShowsThisCode() throws {
        let here = URL(fileURLWithPath: #filePath)
        let package = here.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        func lines(_ text: String) -> String {
            text.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.joined(separator: "\n")
        }
        let readme = try String(contentsOf: package.appendingPathComponent("README.md"), encoding: .utf8)
        let code = lines(try String(contentsOf: here, encoding: .utf8))
        let examples = readme.components(separatedBy: "```swift\n").dropFirst().map { $0.components(separatedBy: "```")[0] }
        XCTAssertEqual(examples.count, 4)
        for example in examples { XCTAssertTrue(code.contains(lines(example)), example) }

        // Every name the text uses is one the package has.
        let sdk = try String(contentsOf: package.appendingPathComponent("Sources/AudrenSDK/AudrenSDK.swift"), encoding: .utf8)
        let names = Set(sdk.components(separatedBy: CharacterSet.alphanumerics.inverted))
        let used = readme.components(separatedBy: "`").filter { $0.range(of: "^\\.?[a-z][A-Za-z0-9]*$", options: .regularExpression) != nil }
        XCTAssertGreaterThan(used.count, 30)
        for name in Set(used).subtracting(["mainnet"]) {
            XCTAssertTrue(names.contains(name.trimmingCharacters(in: .punctuationCharacters)), name)
        }
    }
}
