# `AudrenSDK` — Audren Swift SDK (iOS & macOS)

Native Swift Package (`swift-tools-version: 5.10`) for **Audren** (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`), targeting **iOS 15+** and **macOS 13+** (Apple `Darwin` modulemap; host tests run on macOS).

Backed by the canonical Rust core (`crates/client` + `crates/audren-circuits` via `crates/audren-ffi` + UniFFI) with **118 zero-panic exports** (Bech32m low-order X25519 `view_pk` rejection, `isValidAudrenAddress` & `audren:<aud1...>` payment URI codecs, `audren-bearer/v1` portable PQ bearer notes (`audb1...` codec, `#fragment`-only claim URIs, HRW decoy inspection planning, offline PQ verification & sender recovery), `<REDACTED>` formatting on all 20 secret-bearing structs, full zero-indexer `CompactWalletStore` lane/subroot/nullifier ingestion, pruning, summaries, offline witness extraction, 1-call store JoinSplit proving, Mode 1 receipt export, HRW decoy selection, multi-asset portfolio holdings verification, `excludeNullifiers` across coin-selection/consolidation/threshold planners, `v1.7.0` `Deposit` `0x10`/`0x20` & `ArchiveRoot` `Tag 10` / `RootCheckpoint` `AUD1CP01`, PQ symmetric self-memos, `VaultGuard`/`PoolGuardian`/`TripSoundnessCanary`, `decayedVaultGuardUsed`, `planMultiNoteSpendFfi`, native 1-call Mode 3 live ZK holdings proving & verification, Token-2022 self-pay/hook helpers, and protocol-neutral `ExecViaEscrow` flags & `extraWritablePubkeys`) so mobile apps run native local BN254 Groth16 proving (`17,861` R1CS, 4-ary Depth-20 global MASP, 16-lane-capable architecture) with zero cryptographic re-implementation drift. Verified byte-for-byte against [`spec/test-vectors.json`](../../spec/test-vectors.json) on every CI run.

For maintainer rules, see [`AGENTS.md`](AGENTS.md).

## Core Building Blocks & Scope

1. **Keys, Payment URIs, Disclosure & Mode 3 Holdings Proofs** — `deriveKeysFromSeed`, `deriveSubaccountKeys`, `exportFullViewingKey`, `exportSubaccountFullViewingKey`, `deriveDefiSessionKeypair` (pseudonymous session keypair for stateful public DeFi), `encodeAudrenAddress`, `decodeAudrenAddress`, `isValidAudrenAddress` *(infallible)*, `buildAudrenPaymentUri`, `parseAudrenPaymentUri`, `deriveAssetIdBytes`, `poseidonHash`, `computeBalanceProofCtxHash`, `deriveGatewayHoldingsChallengeFfi`, `planThresholdBalanceProofFfi`, `proveThresholdBalanceFromStoreFfi`, `verifyGroth16Proof192Ffi`, `verifyThresholdBalanceProofCryptoFfi`, `balanceProofRpcAccountsFfi`, `portfolioBalanceProofRpcAccountsFfi`, `verifyThresholdBalanceProofOnChainFfi`, `verifyThresholdBalanceProofOnChainWithCheckpointsFfi`, `verifyPortfolioHoldingsOnChainFfi`, `encodeBalanceProofHeaderFfi`, `decodeBalanceProofHeaderFfi`
2. **Portable PQ Bearer Notes (`audren-bearer/v1`, `audb1...`)** — `isValidBearerNoteFfi` *(infallible)*, `deriveBearerSeedFfi`, `deriveBearerKeysFfi`, `prepareBearerNoteFfi`, `prepareDynamicBearerDepositFfi`, `encodeBearerNoteFfi`, `buildBearerClaimUriFfi`, `decodeBearerNoteFfi`, `planBearerInspectPagesFfi`, `planBearerInspectNullifiersFfi`, `verifyBearerNoteFromAccountsFfi`, `scanPagesForBearerSecretFfi`
3. **PDAs, Zero-Copy Decoders & Snapshot Selection** — `derivePoolPda`, `deriveVaultAuthPda`, `deriveLanePda`, `deriveLaneRentPda`, `deriveSubtreePda`, `deriveSubrootPda`, `deriveMemoPda`, `deriveNfPagePda`, `deriveRootsPda`, `deriveNullifierPda`, `deriveEscrowPda`, `deriveUnwrapPda`, `deriveGuardianPda`, `deriveVaultGuardPda`, `deriveRootCheckpointPda`, `deriveAta`, `decodePoolStateAccount`, `decodePoolGuardianAccount`, `decodeVaultGuardAccount`, `decodeRootCheckpoint`, `decayedVaultGuardUsed`, `evaluateVaultGuardOutflow`, `decodeLaneHeaderAccount`, `decodeGlobalRootHistoryAccount`, `selectRootSnapshotForNotes`
4. **Wallet Store Schema, Coin Selection & Memos** — `deriveSelfMemoKey`, `deriveDecoyKey`, `encryptNoteMemo`, `encryptSelfNoteMemo`, `prepareDynamicNoteMemo`, `prepareDynamicSelfNoteMemo`, `prepareDynamicDepositForRecipientFfi`, `checkMemoViewTag`, `decryptAndVerifyMemoEntry`, `verifySelectiveDisclosureProof`, `compactStoreNewJson` (initializes the canonical `CompactWalletStore` JSON schema; pair with ordinary Solana RPC `getMultipleAccounts` page fetches), `compactStoreIngestLanePagesFfi`, `compactStoreIngestSubrootPagesFfi`, `compactStoreIngestNullifierPagesFfi`, `compactStorePruneSealedBeforeRootHistoryFfi`, `compactStoreSummaryFfi`, `compactStoreBuildWitnessesFromRootHistoryFfi`, `compactStoreExportSelectiveDisclosureProofFfi`, `selectHrwSealedDecoysFfi`, `selectInputNotesFfi`, `planConsolidationPairsFfi`, `planMultiNoteSpendFfi` (unopinionated 2-input coin selection & batch merge planner across `FfiNoteSelectionStrategy` (`.privacyConsolidate` / `.economy` / `.largestFirst`))
5. **Local BN254 Groth16 Prover, Auto-OpenPage & Builders** — `compactStoreProveJoinsplitFfi` (1-call store JoinSplit prover), `proveJoinsplitWitnessBytes` (proves canonical `4,611 B` binary witnesses into `192 B` Groth16 proofs — see [`crates/audren-circuits/src/lib.rs`](../../crates/audren-circuits/src/lib.rs) and [`audren-xyz/examples/swift/quickstart`](https://github.com/audren-xyz/examples/tree/main/swift/quickstart) for the exact binary witness layout), `computeTransactCtxHashFfi`, `computeExecCtxHashFfi`, `computeSoundnessCanaryPublicInput`, `deterministicNoteRentFeeFfi` *(infallible)*, `computePageRolloversFfi` *(infallible)*, `planAutoOpenPages`, `recommendedCuLimitOpenPage` *(infallible)*, `recommendedCuLimitDeposit` *(infallible)*, `recommendedCuLimitTransact` *(infallible)*, `recommendedCuLimitExecViaEscrow` *(infallible)*, `recommendedCuLimitTripSoundnessCanary` *(infallible)*, `recommendedCuLimitArchiveRootFfi` *(infallible)*, `buildInitPoolIx`, `buildInitLaneIx`, `buildOpenPageIx` *(defaults `maxPayerDeficit = nil` -> `0` fail-closed)*, `buildDepositIx`, `buildInitRootHistoryIx`, `buildTransactIx`, `buildExecViaEscrowIx`, `buildSetPausedIx`, `buildUpdatePoolIx`, `buildTripSoundnessCanaryIx`, `buildArchiveRootIx`
6. **Gateway, Token-2022 & Escrow CPI** — `canonicalProgramId` *(infallible)*, `protocolVersion` *(infallible)*, `defaultRelayUrl` *(infallible)*, `defaultDevnetRelayUrl` *(infallible)*, `jupiterCpiExcludedDexes` *(infallible)*, `parseToken2022TransferHookFfi` *(infallible)*, `deriveExtraAccountMetaListPdaFfi`, `inspectToken2022UnsafeSelfPayFfi` *(infallible)*, `computeExecRouterInputAmountFfi` *(infallible)*

> **Scope & optional Gateways:** `AudrenSDK` provides native proving (both 1-call `compactStoreProveJoinsplitFfi` from `CompactWalletStore` and prepared `4,611 B` witness proving), native 1-call Mode 3 holdings & multi-asset portfolio verification, offline `CompactWalletStore` lane/subroot/nullifier/Mode-1 receipt/witness helpers, HRW decoy selection, PDA/layout/snapshot/auto-`OpenPage`/CU helpers, and all 11 instruction builders (`ArchiveRoot` Tag 10 & `Deposit` `0x10`/`0x20` live on Mainnet & Devnet `v1.7.0`). Network transport (batched Solana RPC fetches, Solana Transaction v1 framing, and optional HTTP [`audren-gateway/v1`](https://github.com/audren-xyz/gateway) submission — or Direct Self-Pay / one-time burner wallet with zero gateway) is supplied by the host app.
>
> **Post-Quantum Readiness (`v1.7.0` / SDK `v1.7.4`):** Note ownership (`spendPk`, `nk`), commitments, nullifiers, and the Depth-20 Merkle tree are 100% hash-based (zero ECC spend keys). Use `encryptSelfNoteMemo` (`deriveSelfMemoKey`) and `prepareBearerNoteFfi` for static self-owned deposits, change, and `audren-bearer/v1` portable bearer links (symmetric `nk`-keyed ChaCha20-Poly1305 AEAD with zero recipient X25519 HNDL exposure), `prepareDynamicSelfNoteMemo` / `prepareDynamicBearerDepositFfi` for `nk`-derived XOR-masked dynamic `AUD1DYN1`/`AUD1RFD1` outputs and refunds, and `deriveDecoyKey` for `nk`-rooted HRW RPC decoys. BN254 proof soundness, third-party X25519 recipient memos (confidentiality only), and Solana L1 Ed25519 remain classical today and are protected on-chain via `VaultGuard`, `PoolGuardian`, `PAUSE_HARD_FREEZE`, and `TripSoundnessCanary` (`Tag 9`); see [`docs/CRYPTOGRAPHIC_RESPONSE.md`](../../docs/CRYPTOGRAPHIC_RESPONSE.md).

## Build & Run Conformance Tests Locally (macOS 13+ / Swift 5.10)

Bindings are already committed in git — only the native Rust FFI library needs to be built:

```bash
# 1. Build native Rust FFI library (from repo root)
cargo build -p audren-ffi --release

# 2. Run full Swift conformance & Groth16 prover suite (optional: AUDREN_FFI_LIB_DIR=/path/to/release)
(cd packages/swift && swift test)
```

*(Maintainers modifying `crates/audren-ffi/src/lib.rs` should run `./scripts/build-mobile-sdks.sh bindings` to regenerate Swift + Kotlin bindings and re-apply `<REDACTED>` redaction.)*

## Packaging for iOS (`XCFramework`) & SwiftPM Integration

```bash
# macOS + Xcode + rustup targets: aarch64-apple-ios, aarch64-apple-ios-sim, x86_64-apple-ios
./scripts/build-mobile-sdks.sh ios
# Produces packages/swift/AudrenFFI.xcframework
```

> **SwiftPM binaryTarget & XCFramework ABI match:** `packages/swift/Package.swift` uses `.unsafeFlags` to link the local host build (`target/release` or `AUDREN_FFI_LIB_DIR`), which works for local `.package(path: ...)` dependencies (as in `audren-xyz/examples/swift/quickstart`). For remote / App Store iOS distribution without `.unsafeFlags`, vendor or fork `packages/swift/Package.swift`, replace its `AudrenFFI` C target with `.binaryTarget(...)`, and remove the host `.unsafeFlags` linker flags:
> - **Using `v1.7.2+` / `main` (`118` exports, adding `audren-bearer/v1` and `audren:` payment URIs):** Build a matching iOS device + simulator `AudrenFFI.xcframework` locally via `./scripts/build-mobile-sdks.sh ios` until an updated `118`-export XCFramework release asset is published.
> - **Using `103`-export bindings (`v1.7.0` / `v1.7.1`):** GitHub Release [`v1.7.0`](https://github.com/audren-xyz/audren/releases/tag/v1.7.0) attaches the `v1.7.0` iOS device + simulator XCFramework (`103`-function ABI; `checksum: "20d107890668d0c66512d0c03787d87a9724df9f030b74dba8048bc8eed22ea0"`, ABI-compatible with `v1.7.0`/`v1.7.1` bindings) — **do not** link `v1.7.2+` / `main` Swift sources (`118` exports) against it (the 15 new `v1.7.2+` UniFFI symbols will fail to link).

## Quick Example

```swift
import AudrenSDK
import Foundation

let seed = Data((0..<32).map { _ in UInt8.random(in: 0...255) }) // Use SecRandomCopyBytes in production
let alice = try deriveKeysFromSeed(seed: seed)
let sub1 = try deriveSubaccountKeys(seed: seed, accountIndex: 1)
let fvk = try exportFullViewingKey(seed: seed)
let pool = try derivePoolPda(programId: canonicalProgramId(), poolId: 0)
let storeJson = try compactStoreNewJson(poolId: 0, birthdaySlot: 0)
```
