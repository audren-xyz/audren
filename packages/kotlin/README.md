# `xyz.audren.sdk` — Audren Kotlin SDK (Android & JVM)

Native Kotlin SDK (`xyz.audren:audren-sdk-kotlin:1.7.0`) for **Audren** (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`), targeting **Android (API 24+)** and **JVM 21+** (**Gradle `9.7.1`**, no `./gradlew` wrapper).

Backed by the canonical Rust core (`crates/client` + `crates/audren-circuits` via `crates/audren-ffi` + UniFFI + JNA `5.15.0`) with **118 zero-panic exports** (Bech32m low-order X25519 `view_pk` rejection, `isValidAudrenAddress` & `audren:<aud1...>` payment URI codecs, `audren-bearer/v1` portable PQ bearer notes (`audb1...` codec, `#fragment`-only claim URIs, HRW decoy inspection planning, offline PQ verification & sender recovery), `<REDACTED>` `toString()` overrides on all 20 secret-bearing structs, full zero-indexer `CompactWalletStore` lane/subroot/nullifier ingestion, pruning, summaries, offline witness extraction, 1-call store JoinSplit proving, Mode 1 receipt export, HRW decoy selection, multi-asset portfolio holdings verification, `excludeNullifiers` across coin-selection/consolidation/threshold planners, `v1.7.0` `Deposit` `0x10`/`0x20` & `ArchiveRoot` `Tag 10` / `RootCheckpoint` `AUD1CP01`, PQ symmetric self-memos, `VaultGuard`/`PoolGuardian`/`TripSoundnessCanary`, `decayedVaultGuardUsed`, `planMultiNoteSpendFfi`, native 1-call Mode 3 live ZK holdings proving & verification, Token-2022 self-pay/hook helpers, and protocol-neutral `ExecViaEscrow` flags & `extraWritablePubkeys`) so Android wallets and JVM backends run native local BN254 Groth16 proving (`17,861` R1CS, 4-ary Depth-20 global MASP, 16-lane-capable architecture) with zero cryptographic re-implementation drift. Verified byte-for-byte against [`spec/test-vectors.json`](../../spec/test-vectors.json) on every CI run.

For maintainer rules, see [`AGENTS.md`](AGENTS.md).

## Core Building Blocks & Scope

1. **Keys, Payment URIs, Disclosure & Mode 3 Holdings Proofs** — `deriveKeysFromSeed`, `deriveSubaccountKeys`, `exportFullViewingKey`, `exportSubaccountFullViewingKey`, `deriveDefiSessionKeypair` (pseudonymous session keypair for stateful public DeFi), `encodeAudrenAddress`, `decodeAudrenAddress`, `isValidAudrenAddress` *(infallible)*, `buildAudrenPaymentUri`, `parseAudrenPaymentUri`, `deriveAssetIdBytes`, `poseidonHash`, `computeBalanceProofCtxHash`, `deriveGatewayHoldingsChallengeFfi`, `planThresholdBalanceProofFfi`, `proveThresholdBalanceFromStoreFfi`, `verifyGroth16Proof192Ffi`, `verifyThresholdBalanceProofCryptoFfi`, `balanceProofRpcAccountsFfi`, `portfolioBalanceProofRpcAccountsFfi`, `verifyThresholdBalanceProofOnChainFfi`, `verifyThresholdBalanceProofOnChainWithCheckpointsFfi`, `verifyPortfolioHoldingsOnChainFfi`, `encodeBalanceProofHeaderFfi`, `decodeBalanceProofHeaderFfi`
2. **Portable PQ Bearer Notes (`audren-bearer/v1`, `audb1...`)** — `isValidBearerNoteFfi` *(infallible)*, `deriveBearerSeedFfi`, `deriveBearerKeysFfi`, `prepareBearerNoteFfi`, `prepareDynamicBearerDepositFfi`, `encodeBearerNoteFfi`, `buildBearerClaimUriFfi`, `decodeBearerNoteFfi`, `planBearerInspectPagesFfi`, `planBearerInspectNullifiersFfi`, `verifyBearerNoteFromAccountsFfi`, `scanPagesForBearerSecretFfi`
3. **PDAs, Zero-Copy Decoders & Snapshot Selection** — `derivePoolPda`, `deriveVaultAuthPda`, `deriveLanePda`, `deriveLaneRentPda`, `deriveSubtreePda`, `deriveSubrootPda`, `deriveMemoPda`, `deriveNfPagePda`, `deriveRootsPda`, `deriveNullifierPda`, `deriveEscrowPda`, `deriveUnwrapPda`, `deriveGuardianPda`, `deriveVaultGuardPda`, `deriveRootCheckpointPda`, `deriveAta`, `decodePoolStateAccount`, `decodePoolGuardianAccount`, `decodeVaultGuardAccount`, `decodeRootCheckpoint`, `decayedVaultGuardUsed`, `evaluateVaultGuardOutflow`, `decodeLaneHeaderAccount`, `decodeGlobalRootHistoryAccount`, `selectRootSnapshotForNotes`
4. **Wallet Store Schema, Coin Selection & Memos** — `deriveSelfMemoKey`, `deriveDecoyKey`, `encryptNoteMemo`, `encryptSelfNoteMemo`, `prepareDynamicNoteMemo`, `prepareDynamicSelfNoteMemo`, `prepareDynamicDepositForRecipientFfi`, `checkMemoViewTag`, `decryptAndVerifyMemoEntry`, `verifySelectiveDisclosureProof`, `compactStoreNewJson` (initializes the canonical `CompactWalletStore` JSON schema; pair with ordinary Solana RPC `getMultipleAccounts` page fetches), `compactStoreIngestLanePagesFfi`, `compactStoreIngestSubrootPagesFfi`, `compactStoreIngestNullifierPagesFfi`, `compactStorePruneSealedBeforeRootHistoryFfi`, `compactStoreSummaryFfi`, `compactStoreBuildWitnessesFromRootHistoryFfi`, `compactStoreExportSelectiveDisclosureProofFfi`, `selectHrwSealedDecoysFfi`, `selectInputNotesFfi`, `planConsolidationPairsFfi`, `planMultiNoteSpendFfi` (unopinionated 2-input coin selection & batch merge planner across `FfiNoteSelectionStrategy` (`PRIVACY_CONSOLIDATE` / `ECONOMY` / `LARGEST_FIRST`))
5. **Local BN254 Groth16 Prover, Auto-OpenPage & Builders** — `compactStoreProveJoinsplitFfi` (1-call store JoinSplit prover), `proveJoinsplitWitnessBytes` (proves canonical `4,611 B` binary witnesses into `192 B` Groth16 proofs — see [`crates/audren-circuits/src/lib.rs`](../../crates/audren-circuits/src/lib.rs) and [`audren-xyz/examples/kotlin/quickstart`](https://github.com/audren-xyz/examples/tree/main/kotlin/quickstart) for the exact binary witness layout), `computeTransactCtxHashFfi`, `computeExecCtxHashFfi`, `computeSoundnessCanaryPublicInput`, `deterministicNoteRentFeeFfi` *(infallible)*, `computePageRolloversFfi` *(infallible)*, `planAutoOpenPages`, `recommendedCuLimitOpenPage` *(infallible)*, `recommendedCuLimitDeposit` *(infallible)*, `recommendedCuLimitTransact` *(infallible)*, `recommendedCuLimitExecViaEscrow` *(infallible)*, `recommendedCuLimitTripSoundnessCanary` *(infallible)*, `recommendedCuLimitArchiveRootFfi` *(infallible)*, `buildInitPoolIx`, `buildInitLaneIx`, `buildOpenPageIx` *(defaults `maxPayerDeficit = null` -> `0uL` fail-closed)*, `buildDepositIx`, `buildInitRootHistoryIx`, `buildTransactIx`, `buildExecViaEscrowIx`, `buildSetPausedIx`, `buildUpdatePoolIx`, `buildTripSoundnessCanaryIx`, `buildArchiveRootIx`
6. **Gateway, Token-2022 & Escrow CPI** — `canonicalProgramId` *(infallible)*, `protocolVersion` *(infallible)*, `defaultRelayUrl` *(infallible)*, `defaultDevnetRelayUrl` *(infallible)*, `jupiterCpiExcludedDexes` *(infallible)*, `parseToken2022TransferHookFfi` *(infallible)*, `deriveExtraAccountMetaListPdaFfi`, `inspectToken2022UnsafeSelfPayFfi` *(infallible)*, `computeExecRouterInputAmountFfi` *(infallible)*

> **Scope & optional Gateways:** `xyz.audren.sdk` provides native proving (both 1-call `compactStoreProveJoinsplitFfi` from `CompactWalletStore` and prepared `4,611 B` witness proving), native 1-call Mode 3 holdings & multi-asset portfolio verification, offline `CompactWalletStore` lane/subroot/nullifier/Mode-1 receipt/witness helpers, HRW decoy selection, PDA/layout/snapshot/auto-`OpenPage`/CU helpers, and all 11 instruction builders (`ArchiveRoot` Tag 10 & `Deposit` `0x10`/`0x20` live on Mainnet & Devnet `v1.7.0`). Network transport (batched Solana RPC fetches, Solana Transaction v1 framing, and optional HTTP [`audren-gateway/v1`](https://github.com/audren-xyz/gateway) submission — or Direct Self-Pay / one-time burner wallet with zero gateway) is supplied by the host app.
>
> **Post-Quantum Readiness (Program `v1.7.0` / repo tag `v1.7.3`):** Note ownership (`spendPk`, `nk`), commitments, nullifiers, and the Depth-20 Merkle tree are 100% hash-based (zero ECC spend keys). Use `encryptSelfNoteMemo` (`deriveSelfMemoKey`) and `prepareBearerNoteFfi` for static self-owned deposits, change, and `audren-bearer/v1` portable bearer links (symmetric `nk`-keyed ChaCha20-Poly1305 AEAD with zero recipient X25519 HNDL exposure), `prepareDynamicSelfNoteMemo` / `prepareDynamicBearerDepositFfi` for `nk`-derived XOR-masked dynamic `AUD1DYN1`/`AUD1RFD1` outputs and refunds, and `deriveDecoyKey` for `nk`-rooted HRW RPC decoys. BN254 proof soundness, third-party X25519 recipient memos (confidentiality only), and Solana L1 Ed25519 remain classical today and are protected on-chain via `VaultGuard`, `PoolGuardian`, `PAUSE_HARD_FREEZE`, and `TripSoundnessCanary` (`Tag 9`); see [`docs/CRYPTOGRAPHIC_RESPONSE.md`](../../docs/CRYPTOGRAPHIC_RESPONSE.md).

## Build & Run Conformance Tests Locally (JDK 21 + Gradle 9.7.1)

Bindings are already committed in git — only the native Rust FFI library needs to be built:

```bash
# 1. Build native Rust FFI library (from repo root)
cargo build -p audren-ffi --release

# 2. Run full Kotlin conformance & Groth16 prover suite (optional: AUDREN_FFI_LIB_DIR=/path/to/release)
(cd packages/kotlin && gradle test)
```

*(Maintainers modifying `crates/audren-ffi/src/lib.rs` should run `./scripts/build-mobile-sdks.sh bindings` to regenerate Kotlin + Swift bindings and automatically preserve all 20 `<REDACTED>` `toString()` overrides.)*

## Packaging for JVM & Android (`jniLibs`)

`xyz.audren:audren-sdk-kotlin:1.7.0` is not yet published to Maven Central; include it via Gradle composite build in your `settings.gradle.kts`:

```kotlin
includeBuild("/path/to/audren/packages/kotlin")
```

For JVM apps, pass `-Djna.library.path=/path/to/audren/target/release` so JNA locates `libaudren_ffi.{so,dylib}` (`AUDREN_FFI_LIB_DIR` is wired into `jna.library.path` by `packages/kotlin/build.gradle.kts` for `gradle test` and by [`audren-xyz/examples/kotlin/quickstart`](https://github.com/audren-xyz/examples/tree/main/kotlin/quickstart), not by `audren_ffi.kt` itself). For Android apps, cross-compile `libaudren_ffi.so` for all 3 ABIs:

```bash
# Requires Android NDK + `cargo install cargo-ndk` + rustup targets:
#   rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
./scripts/build-mobile-sdks.sh android
# Produces packages/kotlin/src/main/jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libaudren_ffi.so
```

Because `packages/kotlin` is a `kotlin("jvm")` module, exclude the desktop JNA JAR in your Android app's `build.gradle.kts`, add JNA's Android AAR, and include `jniLibs` in `sourceSets`:

```kotlin
android {
    sourceSets["main"].jniLibs.srcDirs("/path/to/audren/packages/kotlin/src/main/jniLibs")
}

dependencies {
    implementation("xyz.audren:audren-sdk-kotlin:1.7.0") {
        exclude(group = "net.java.dev.jna", module = "jna")
    }
    implementation("net.java.dev.jna:jna:5.15.0@aar")
}
```

## Quick Example

```kotlin
import xyz.audren.sdk.*
import java.security.SecureRandom

val seed = ByteArray(32).also { SecureRandom().nextBytes(it) }
val alice = deriveKeysFromSeed(seed)
val sub1 = deriveSubaccountKeys(seed, 1u)
val fvk = exportFullViewingKey(seed)
val pool = derivePoolPda(canonicalProgramId(), 0u)
val storeJson = compactStoreNewJson(0u, 0uL)
```
