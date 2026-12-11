#!/usr/bin/env bash
set -euo pipefail

# Build native `audren-ffi` library and regenerate Swift (iOS/macOS) & Kotlin (Android/JVM)
# bindings from the single Rust `audren-client` core via UniFFI.
#
# Usage:
#   ./scripts/build-mobile-sdks.sh bindings     # Build host release lib + regenerate Swift & Kotlin bindings
#   ./scripts/build-mobile-sdks.sh ios          # Build universal AudrenFFI.xcframework (iOS device + iOS simulator)
#   ./scripts/build-mobile-sdks.sh android      # Build Android jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libaudren_ffi.so

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CMD="${1:-bindings}"

host_lib_ext() {
  case "$(uname -s)" in
    Darwin) echo "dylib" ;;
    Linux)  echo "so" ;;
    *)      echo "dll" ;;
  esac
}

case "$CMD" in
  bindings)
    echo "==> Building audren-ffi (release)..."
    cargo build -p audren-ffi --release

    EXT="$(host_lib_ext)"
    LIB="target/release/libaudren_ffi.${EXT}"
    TMP_SWIFT="$(mktemp -d)"
    trap 'rm -rf "$TMP_SWIFT"' EXIT

    echo "==> Generating Swift bindings..."
    cargo run -p audren-ffi --features bindgen-cli --bin uniffi-bindgen -- \
      generate --library "$LIB" \
      --language swift \
      --no-format \
      --out-dir "$TMP_SWIFT"

    mkdir -p packages/swift/Sources/AudrenSDK packages/swift/Sources/AudrenFFI/include
    cp "$TMP_SWIFT/AudrenSDK.swift" packages/swift/Sources/AudrenSDK/AudrenSDK.swift
    cp "$TMP_SWIFT/audren_ffiFFI.h" packages/swift/Sources/AudrenFFI/include/audren_ffiFFI.h
    cp "$TMP_SWIFT/audren_ffiFFI.modulemap" packages/swift/Sources/AudrenFFI/include/module.modulemap

    echo "==> Generating Kotlin bindings..."
    mkdir -p packages/kotlin/src/main/kotlin
    cargo run -p audren-ffi --features bindgen-cli --bin uniffi-bindgen -- \
      generate --library "$LIB" \
      --language kotlin \
      --no-format \
      --out-dir packages/kotlin/src/main/kotlin

    echo "==> Applying secret-redacted string representations to Swift & Kotlin bindings..."
    python3 - <<'PY'
from pathlib import Path
import re, sys

kt_path = Path("packages/kotlin/src/main/kotlin/xyz/audren/sdk/audren_ffi.kt")
kt = kt_path.read_text(encoding="utf-8")
kt_patches = [
    (
        "FfiAudrenKeys",
        '    override fun toString(): String =\n'
        '        "FfiAudrenKeys(spendSk=<REDACTED>, spendPk=<${spendPk.size}B>, nk=<REDACTED>, xwingSeed=<REDACTED>, xwingPk=<${xwingPk.size}B>, kemKeyHash=<${kemKeyHash.size}B>, shortAddress=$shortAddress, fullAddress=<${fullAddress.length}c>)"\n',
    ),
    (
        "FfiDefiSessionKeypair",
        '    override fun toString(): String =\n'
        '        "FfiDefiSessionKeypair(protocolTag=$protocolTag, sessionNonce=$sessionNonce, secretKey=<REDACTED>, pubkeyB58=$pubkeyB58)"\n',
    ),
    (
        "FfiFullViewingKey",
        '    override fun toString(): String =\n'
        '        "FfiFullViewingKey(spendPk=<${spendPk.size}B>, nk=<REDACTED>, xwingSeed=<REDACTED>)"\n',
    ),
    (
        "FfiXWingEncapResult",
        '    override fun toString(): String =\n'
        '        "FfiXWingEncapResult(sharedSecret=<REDACTED>, ciphertext=<${ciphertext.size}B>, kemId=<${kemId.size}B>)"\n',
    ),
    (
        "FfiProveHoldingsParams",
        '    override fun toString(): String =\n'
        '        "FfiProveHoldingsParams(spendSk=<REDACTED>, storeJson=<REDACTED>, treeAccountData=<${treeAccountData.size}B>, rootsAccountData=<${rootsAccountData.size}B>, programId=$programId, mint=$mint, minThreshold=$minThreshold, verifierDomain=$verifierDomain, expiresAtUnix=$expiresAtUnix, maxSubProofs=$maxSubProofs)"\n',
    ),
    (
        "FfiEncryptedXWingMemo",
        '    override fun toString(): String =\n'
        '        "FfiEncryptedXWingMemo(memoEntry=<${memoEntry.size}B>, kemCt=<${kemCt.size}B>, stealthOwner=<${stealthOwner.size}B>, tweak=<REDACTED>, blinding=<REDACTED>)"\n',
    ),
    (
        "FfiEncryptedSelfMemo",
        '    override fun toString(): String =\n'
        '        "FfiEncryptedSelfMemo(memoEntry=<${memoEntry.size}B>, stealthOwner=<${stealthOwner.size}B>, tweak=<REDACTED>, blinding=<REDACTED>)"\n',
    ),
    (
        "FfiDynamicMemoPrep",
        '    override fun toString(): String =\n'
        '        "FfiDynamicMemoPrep(dynMemoHead=<${dynMemoHead.size}B>, dynMask72=<REDACTED>, memoInput106=<REDACTED>, kemCt=<${kemCt?.size ?: 0}B>, stealthOwner=<${stealthOwner.size}B>, userPre=<${userPre.size}B>, tweak=<REDACTED>, blinding=<REDACTED>)"\n',
    ),
    (
        "FfiDecryptedMemo",
        '    override fun toString(): String =\n'
        '        "FfiDecryptedMemo(stealthOwner=<${stealthOwner.size}B>, tweak=<REDACTED>, blinding=<REDACTED>, amount=$amount, mint=<${mint.size}B>, isDynamic=$isDynamic, isRefund=$isRefund)"\n',
    ),
    (
        "FfiSelectiveDisclosureProof",
        '    override fun toString(): String =\n'
        '        "FfiSelectiveDisclosureProof(recipientSpendPk=<${recipientSpendPk.size}B>, mint=<${mint.size}B>, amount=$amount, tweak=<REDACTED>, effectiveBlinding=<REDACTED>, commitment=<${commitment.size}B>, bundleIndex=$bundleIndex, slotInBundle=$slotInBundle)"\n',
    ),
    (
        "FfiParsedSelectiveDisclosureProof",
        '    override fun toString(): String =\n'
        '        "FfiParsedSelectiveDisclosureProof(poolId=$poolId, proof=$proof, secrets=<REDACTED>)"\n',
    ),
    (
        "FfiDepositParams",
        '    override fun toString(): String =\n'
        '        "FfiDepositParams(programId=$programId, depositor=$depositor, poolId=$poolId, mint=$mint, amount=$amount, userPre=<${userPre.size}B>, memo106=<REDACTED>)"\n',
    ),
    (
        "FfiExecCtxHashParams",
        '    override fun toString(): String =\n'
        '        "FfiExecCtxHashParams(programId=$programId, poolId=$poolId, escrowShard=$escrowShard, amountIn=$amountIn, minAmountOut=$minAmountOut, outBlinding=<REDACTED>, rfdBlinding=<REDACTED>, dynMask72=<REDACTED>, routerProg=$routerProg)"\n',
    ),
    (
        "FfiExecViaEscrowParams",
        '    override fun toString(): String =\n'
        '        "FfiExecViaEscrowParams(programId=$programId, payer=$payer, poolId=$poolId, escrowShard=$escrowShard, amountIn=$amountIn, minAmountOut=$minAmountOut, outBlinding=<REDACTED>, dynMask72=<REDACTED>, routerProg=$routerProg)"\n',
    ),
    (
        "FfiStoreMutationResult",
        '    override fun toString(): String =\n'
        '        "FfiStoreMutationResult(storeJson=<REDACTED>, count=$count)"\n',
    ),
    (
        "FfiJoinSplitOutputSpec",
        '    override fun toString(): String =\n'
        '        "FfiJoinSplitOutputSpec(stealthOwner=<${stealthOwner.size}B>, mint=$mint, amount=$amount, blinding=<REDACTED>)"\n',
    ),
    (
        "FfiProveJoinSplitFromStoreParams",
        '    override fun toString(): String =\n'
        '        "FfiProveJoinSplitFromStoreParams(spendSk=<REDACTED>, storeJson=<REDACTED>, inputCoordsCount=${inputCoords.size}, outputsCount=${outputs.size}, txAssetMint=$txAssetMint, publicAssetMint=$publicAssetMint, publicAmountOut=$publicAmountOut, relayerFeeAmount=$relayerFeeAmount, omitNf1=$omitNf1, execOutBlinding=<REDACTED>, execRfdBlinding=<REDACTED>)"\n',
    ),
    (
        "FfiEncodeBearerNoteParams",
        '    override fun toString(): String =\n'
        '        "FfiEncodeBearerNoteParams(network=$network, poolId=$poolId, bundleIndex=$bundleIndex, memoIndex=$memoIndex, secret=<REDACTED>)"\n',
    ),
    (
        "FfiDecodedBearerNote",
        '    override fun toString(): String =\n'
        '        "FfiDecodedBearerNote(version=$version, network=$network, poolId=$poolId, bundleIndex=$bundleIndex, memoIndex=$memoIndex, secret=<REDACTED>, shortAddress=$shortAddress)"\n',
    ),
    (
        "FfiPreparedBearerNote",
        '    override fun toString(): String =\n'
        '        "FfiPreparedBearerNote(stealthOwner=<${stealthOwner.size}B>, tweak=<REDACTED>, blinding=<REDACTED>, userPre=<${userPre.size}B>, memoEntry=<${memoEntry.size}B>, amount=$amount, mint=<${mint.size}B>)"\n',
    ),
    (
        "FfiPreparedDynamicBearerDeposit",
        '    override fun toString(): String =\n'
        '        "FfiPreparedDynamicBearerDeposit(stealthOwner=<${stealthOwner.size}B>, tweak=<REDACTED>, blinding=<REDACTED>, userPre=<${userPre.size}B>, dynMemoHead=<${dynMemoHead.size}B>, dynMask72=<REDACTED>, memoInput106=<REDACTED>)"\n',
    ),
    (
        "FfiInspectedBearerNote",
        '    override fun toString(): String =\n'
        '        "FfiInspectedBearerNote(status=$status, network=$network, poolId=$poolId, bundleIndex=$bundleIndex, slotInBundle=$slotInBundle, mintB58=$mintB58, amount=$amount, paymentIdDisplay=<REDACTED>, isDynamic=$isDynamic, nullifierPda=<REDACTED>, tweak=<REDACTED>, blinding=<REDACTED>, ownedNoteJson=<REDACTED>)"\n',
    ),
    (
        "FfiOwnedNoteSummary",
        '    override fun toString(): String =\n'
        '        "FfiOwnedNoteSummary(bundleIndex=$bundleIndex, slotInBundle=$slotInBundle, bundleKind=$bundleKind, memoIndex=$memoIndex, mint=$mint, amount=$amount, nullifierHex=<REDACTED>, spent=$spent, authenticated=$authenticated)"\n',
    ),
]
for cls, override_code in kt_patches:
    marker = f'"{cls}('
    if marker in kt:
        continue
    pattern = re.compile(
        rf"(data class {cls}\s*\(.*?\)\s*\{{)\s*(\n\s*companion object\b)",
        re.S,
    )
    kt_new, count = pattern.subn(rf"\1\n{override_code}\2", kt, count=1)
    if count != 1:
        sys.exit(f"Error: Failed to inject Kotlin toString() redaction for {cls}")
    kt = kt_new
kt_path.write_text(kt, encoding="utf-8")

swift_path = Path("packages/swift/Sources/AudrenSDK/AudrenSDK.swift")
swift = swift_path.read_text(encoding="utf-8")
swift_redaction = """
// Secret-redacted string descriptions for sensitive key material (re-applied by scripts/build-mobile-sdks.sh)
extension FfiAudrenKeys: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiAudrenKeys(spendSk=<REDACTED>, spendPk=<\\(spendPk.count)B>, nk=<REDACTED>, xwingSeed=<REDACTED>, xwingPk=<\\(xwingPk.count)B>, kemKeyHash=<\\(kemKeyHash.count)B>, shortAddress=\\(shortAddress), fullAddress=<\\(fullAddress.count)c>)"
    }
    public var debugDescription: String { description }
}

extension FfiDefiSessionKeypair: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiDefiSessionKeypair(protocolTag=\\(protocolTag), sessionNonce=\\(sessionNonce), secretKey=<REDACTED>, pubkeyB58=\\(pubkeyB58))"
    }
    public var debugDescription: String { description }
}

extension FfiFullViewingKey: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiFullViewingKey(spendPk=<\\(spendPk.count)B>, nk=<REDACTED>, xwingSeed=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiXWingEncapResult: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiXWingEncapResult(sharedSecret=<REDACTED>, ciphertext=<\\(ciphertext.count)B>, kemId=<\\(kemId.count)B>)"
    }
    public var debugDescription: String { description }
}

extension FfiProveHoldingsParams: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiProveHoldingsParams(spendSk=<REDACTED>, storeJson=<REDACTED>, treeAccountData=<\\(treeAccountData.count)B>, rootsAccountData=<\\(rootsAccountData.count)B>, programId=\\(String(describing: programId)), mint=\\(mint), minThreshold=\\(minThreshold), verifierDomain=\\(verifierDomain), expiresAtUnix=\\(expiresAtUnix), maxSubProofs=\\(maxSubProofs))"
    }
    public var debugDescription: String { description }
}

extension FfiEncryptedXWingMemo: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiEncryptedXWingMemo(memoEntry=<\\(memoEntry.count)B>, kemCt=<\\(kemCt.count)B>, stealthOwner=<\\(stealthOwner.count)B>, tweak=<REDACTED>, blinding=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiEncryptedSelfMemo: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiEncryptedSelfMemo(memoEntry=<\\(memoEntry.count)B>, stealthOwner=<\\(stealthOwner.count)B>, tweak=<REDACTED>, blinding=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiDynamicMemoPrep: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiDynamicMemoPrep(dynMemoHead=<\\(dynMemoHead.count)B>, dynMask72=<REDACTED>, memoInput106=<REDACTED>, kemCt=<\\(kemCt?.count ?? 0)B>, stealthOwner=<\\(stealthOwner.count)B>, userPre=<\\(userPre.count)B>, tweak=<REDACTED>, blinding=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiDecryptedMemo: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiDecryptedMemo(stealthOwner=<\\(stealthOwner.count)B>, tweak=<REDACTED>, blinding=<REDACTED>, amount=\\(amount), mint=<\\(mint.count)B>, isDynamic=\\(isDynamic), isRefund=\\(isRefund))"
    }
    public var debugDescription: String { description }
}

extension FfiSelectiveDisclosureProof: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiSelectiveDisclosureProof(recipientSpendPk=<\\(recipientSpendPk.count)B>, mint=<\\(mint.count)B>, amount=\\(amount), tweak=<REDACTED>, effectiveBlinding=<REDACTED>, commitment=<\\(commitment.count)B>, bundleIndex=\\(bundleIndex), slotInBundle=\\(slotInBundle))"
    }
    public var debugDescription: String { description }
}

extension FfiParsedSelectiveDisclosureProof: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiParsedSelectiveDisclosureProof(poolId=\\(poolId), proof=\\(proof), secrets=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiDepositParams: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiDepositParams(programId=\\(programId), depositor=\\(depositor), poolId=\\(poolId), mint=\\(mint), amount=\\(amount), userPre=<\\(userPre.count)B>, memo106=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiExecCtxHashParams: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiExecCtxHashParams(programId=\\(programId), poolId=\\(poolId), escrowShard=\\(escrowShard), amountIn=\\(amountIn), minAmountOut=\\(minAmountOut), outBlinding=<REDACTED>, rfdBlinding=<REDACTED>, dynMask72=<REDACTED>, routerProg=\\(routerProg))"
    }
    public var debugDescription: String { description }
}

extension FfiExecViaEscrowParams: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiExecViaEscrowParams(programId=\\(programId), payer=\\(payer), poolId=\\(poolId), escrowShard=\\(escrowShard), amountIn=\\(amountIn), minAmountOut=\\(minAmountOut), outBlinding=<REDACTED>, dynMask72=<REDACTED>, routerProg=\\(routerProg))"
    }
    public var debugDescription: String { description }
}

extension FfiStoreMutationResult: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiStoreMutationResult(storeJson=<REDACTED>, count=\\(count))"
    }
    public var debugDescription: String { description }
}

extension FfiJoinSplitOutputSpec: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiJoinSplitOutputSpec(stealthOwner=<\\(stealthOwner.count)B>, mint=\\(mint), amount=\\(amount), blinding=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiProveJoinSplitFromStoreParams: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiProveJoinSplitFromStoreParams(spendSk=<REDACTED>, storeJson=<REDACTED>, inputCoordsCount=\\(inputCoords.count), outputsCount=\\(outputs.count), txAssetMint=\\(txAssetMint), publicAssetMint=\\(String(describing: publicAssetMint)), publicAmountOut=\\(publicAmountOut), relayerFeeAmount=\\(relayerFeeAmount), omitNf1=\\(omitNf1), execOutBlinding=<REDACTED>, execRfdBlinding=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiEncodeBearerNoteParams: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiEncodeBearerNoteParams(network=\\(network), poolId=\\(poolId), bundleIndex=\\(bundleIndex), memoIndex=\\(memoIndex), secret=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiDecodedBearerNote: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiDecodedBearerNote(version=\\(version), network=\\(network), poolId=\\(poolId), bundleIndex=\\(bundleIndex), memoIndex=\\(memoIndex), secret=<REDACTED>, shortAddress=\\(shortAddress))"
    }
    public var debugDescription: String { description }
}

extension FfiPreparedBearerNote: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiPreparedBearerNote(stealthOwner=<\\(stealthOwner.count)B>, tweak=<REDACTED>, blinding=<REDACTED>, userPre=<\\(userPre.count)B>, memoEntry=<\\(memoEntry.count)B>, amount=\\(amount), mint=<\\(mint.count)B>)"
    }
    public var debugDescription: String { description }
}

extension FfiPreparedDynamicBearerDeposit: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiPreparedDynamicBearerDeposit(stealthOwner=<\\(stealthOwner.count)B>, tweak=<REDACTED>, blinding=<REDACTED>, userPre=<\\(userPre.count)B>, dynMemoHead=<\\(dynMemoHead.count)B>, dynMask72=<REDACTED>, memoInput106=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiInspectedBearerNote: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiInspectedBearerNote(status=\\(status), network=\\(network), poolId=\\(poolId), bundleIndex=\\(bundleIndex), slotInBundle=\\(slotInBundle), mintB58=\\(mintB58), amount=\\(amount), paymentIdDisplay=<REDACTED>, isDynamic=\\(isDynamic), nullifierPda=<REDACTED>, tweak=<REDACTED>, blinding=<REDACTED>, ownedNoteJson=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiOwnedNoteSummary: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiOwnedNoteSummary(bundleIndex=\\(bundleIndex), slotInBundle=\\(slotInBundle), bundleKind=\\(bundleKind), memoIndex=\\(memoIndex), mint=\\(mint), amount=\\(amount), nullifierHex=<REDACTED>, spent=\\(spent), authenticated=\\(authenticated))"
    }
    public var debugDescription: String { description }
}
"""
if "extension FfiAudrenKeys: CustomStringConvertible" not in swift:
    anchor = "// swiftlint:enable all"
    if anchor not in swift:
        sys.exit("Error: Missing swiftlint footer in AudrenSDK.swift")
    swift = swift.replace(anchor, swift_redaction.lstrip("\n") + "\n" + anchor, 1)
    swift_path.write_text(swift, encoding="utf-8")
PY

    echo "==> Done! Swift -> packages/swift/, Kotlin -> packages/kotlin/"
    ;;

  ios)
    echo "==> Building Apple staticlibs (aarch64-apple-ios, aarch64-apple-ios-sim, x86_64-apple-ios)..."
    cargo build -p audren-ffi --release --target aarch64-apple-ios
    cargo build -p audren-ffi --release --target aarch64-apple-ios-sim
    cargo build -p audren-ffi --release --target x86_64-apple-ios

    SIM_DIR="target/ios-sim-universal"
    mkdir -p "$SIM_DIR"
    lipo -create \
      target/aarch64-apple-ios-sim/release/libaudren_ffi.a \
      target/x86_64-apple-ios/release/libaudren_ffi.a \
      -output "$SIM_DIR/libaudren_ffi.a"

    OUT_XC="packages/swift/AudrenFFI.xcframework"
    rm -rf "$OUT_XC"
    xcodebuild -create-xcframework \
      -library target/aarch64-apple-ios/release/libaudren_ffi.a \
      -headers packages/swift/Sources/AudrenFFI/include \
      -library "$SIM_DIR/libaudren_ffi.a" \
      -headers packages/swift/Sources/AudrenFFI/include \
      -output "$OUT_XC"

    echo "==> Built $OUT_XC"
    ;;

  android)
    if ! command -v cargo-ndk >/dev/null 2>&1; then
      echo "error: cargo-ndk is required (install via 'cargo install cargo-ndk')" >&2
      exit 1
    fi
    OUT_JNI="packages/kotlin/src/main/jniLibs"
    mkdir -p "$OUT_JNI"
    echo "==> Building Android jniLibs (arm64-v8a, armeabi-v7a, x86_64)..."
    cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o "$OUT_JNI" \
      build -p audren-ffi --release
    echo "==> Built Android shared libraries under $OUT_JNI"
    ;;

  *)
    echo "Usage: $0 {bindings|ios|android}" >&2
    exit 1
    ;;
esac
