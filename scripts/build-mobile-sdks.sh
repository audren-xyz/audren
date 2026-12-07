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
import re

kt_path = Path("packages/kotlin/src/main/kotlin/xyz/audren/sdk/audren_ffi.kt")
kt = kt_path.read_text(encoding="utf-8")
kt_patches = [
    (
        "FfiAudrenKeys",
        '    override fun toString(): String =\n'
        '        "FfiAudrenKeys(spendSk=<REDACTED>, spendPk=<32B>, nk=<REDACTED>, viewSk=<REDACTED>, viewPk=<32B>, address=$address)"\n',
    ),
    (
        "FfiDefiSessionKeypair",
        '    override fun toString(): String =\n'
        '        "FfiDefiSessionKeypair(sessionIndex=$sessionIndex, secretSeed=<REDACTED>, pubkeyB58=$pubkeyB58)"\n',
    ),
    (
        "FfiFullViewingKey",
        '    override fun toString(): String =\n'
        '        "FfiFullViewingKey(spendPk=<32B>, nk=<REDACTED>, viewSk=<REDACTED>, viewPk=<32B>)"\n',
    ),
    (
        "FfiProveHoldingsParams",
        '    override fun toString(): String =\n'
        '        "FfiProveHoldingsParams(spendSk=<REDACTED>, storeJson=<REDACTED>, rootHistoryAccountData=<${rootHistoryAccountData.size}B>, programId=$programId, poolId=$poolId, mint=$mint, minThreshold=$minThreshold, verifierDomain=$verifierDomain, expiresAtUnix=$expiresAtUnix, omitNf1=$omitNf1, maxSubProofs=$maxSubProofs)"\n',
    ),
    (
        "FfiEncryptedMemo",
        '    override fun toString(): String =\n'
        '        "FfiEncryptedMemo(tweak=<REDACTED>, blinding=<REDACTED>, stealthOwner=<${stealthOwner.size}B>, commitment=<${commitment.size}B>, memo106=<${memo106.size}B>)"\n',
    ),
    (
        "FfiDynamicMemoPrep",
        '    override fun toString(): String =\n'
        '        "FfiDynamicMemoPrep(tweak=<REDACTED>, blinding=<REDACTED>, dynHead34=<${dynHead34.size}B>, dynMask72=<REDACTED>)"\n',
    ),
    (
        "FfiDynamicDepositPrep",
        '    override fun toString(): String =\n'
        '        "FfiDynamicDepositPrep(stealthOwner=<${stealthOwner.size}B>, blinding=<REDACTED>, dynMemoHead34=<${dynMemoHead34.size}B>, dynMask72=<REDACTED>, dynamicMemoInput106=<REDACTED>)"\n',
    ),
    (
        "FfiDecryptedMemo",
        '    override fun toString(): String =\n'
        '        "FfiDecryptedMemo(tweak=<REDACTED>, blinding=<REDACTED>, amount=$amount, mint=<${mint.size}B>, memoVersion=$memoVersion, memoFlags=$memoFlags, isDynamic=$isDynamic)"\n',
    ),
    (
        "FfiDepositParams",
        '    override fun toString(): String =\n'
        '        "FfiDepositParams(programId=$programId, depositor=$depositor, poolId=$poolId, mint=$mint, laneId=$laneId, amount=$amount, blinding=<REDACTED>, memo106=<${memo106.size}B>)"\n',
    ),
    (
        "FfiExecCtxHashParams",
        '    override fun toString(): String =\n'
        '        "FfiExecCtxHashParams(programId=$programId, poolId=$poolId, outLaneId=$outLaneId, escrowShard=$escrowShard, amountIn=$amountIn, minAmountOut=$minAmountOut, outBlinding=<REDACTED>, dynMask72=<REDACTED>, routerProg=$routerProg)"\n',
    ),
    (
        "FfiExecViaEscrowParams",
        '    override fun toString(): String =\n'
        '        "FfiExecViaEscrowParams(programId=$programId, payer=$payer, poolId=$poolId, outLaneId=$outLaneId, escrowShard=$escrowShard, amountIn=$amountIn, minAmountOut=$minAmountOut, outBlinding=<REDACTED>, dynMask72=<REDACTED>, routerProg=$routerProg)"\n',
    ),
    (
        "FfiIngestLanePagesResult",
        '    override fun toString(): String =\n'
        '        "FfiIngestLanePagesResult(storeJson=<REDACTED>, discoveredCount=$discoveredCount)"\n',
    ),
    (
        "FfiIngestNullifierPagesResult",
        '    override fun toString(): String =\n'
        '        "FfiIngestNullifierPagesResult(storeJson=<REDACTED>, newlySpentCount=$newlySpentCount)"\n',
    ),
    (
        "FfiJoinSplitOutputSpec",
        '    override fun toString(): String =\n'
        '        "FfiJoinSplitOutputSpec(stealthOwner=<${stealthOwner.size}B>, mint=$mint, amount=$amount, blinding=<REDACTED>)"\n',
    ),
    (
        "FfiProveJoinSplitFromStoreParams",
        '    override fun toString(): String =\n'
        '        "FfiProveJoinSplitFromStoreParams(spendSk=<REDACTED>, storeJson=<REDACTED>, inputNotesCount=${inputNotes.size}, outputsCount=${outputs.size}, publicAssetMint=$publicAssetMint, publicAmountOut=$publicAmountOut, relayerFeeAmount=$relayerFeeAmount, omitNf1=$omitNf1, seed32=<REDACTED>)"\n',
    ),
    (
        "FfiEncodeBearerNoteParams",
        '    override fun toString(): String =\n'
        '        "FfiEncodeBearerNoteParams(network=$network, poolId=$poolId, laneId=$laneId, leafIndex=$leafIndex, secret=<REDACTED>)"\n',
    ),
    (
        "FfiDecodedBearerNote",
        '    override fun toString(): String =\n'
        '        "FfiDecodedBearerNote(token=<REDACTED>, version=$version, network=$network, poolId=$poolId, laneId=$laneId, leafIndex=$leafIndex, secret=<REDACTED>)"\n',
    ),
    (
        "FfiPreparedBearerNote",
        '    override fun toString(): String =\n'
        '        "FfiPreparedBearerNote(stealthOwner=<${stealthOwner.size}B>, tweak=<REDACTED>, blinding=<REDACTED>, commitment=<${commitment.size}B>, memo106=<${memo106.size}B>, amount=$amount, mint=<${mint.size}B>)"\n',
    ),
    (
        "FfiPreparedDynamicBearerDeposit",
        '    override fun toString(): String =\n'
        '        "FfiPreparedDynamicBearerDeposit(stealthOwner=<${stealthOwner.size}B>, tweak=<REDACTED>, blinding=<REDACTED>, dynMemoHead34=<${dynMemoHead34.size}B>, dynMask72=<REDACTED>, dynamicMemoInput106=<REDACTED>)"\n',
    ),
    (
        "FfiInspectedBearerNote",
        '    override fun toString(): String =\n'
        '        "FfiInspectedBearerNote(status=$status, network=$network, poolId=$poolId, laneId=$laneId, leafIndex=$leafIndex, mintB58=$mintB58, amount=$amount, paymentIdDisplay=$paymentIdDisplay, isDynamic=$isDynamic, nullifierPda=$nullifierPda, tweak=<REDACTED>, blinding=<REDACTED>)"\n',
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
    assert count == 1, f"Failed to inject Kotlin toString() redaction for {cls}"
    kt = kt_new
kt_path.write_text(kt, encoding="utf-8")

swift_path = Path("packages/swift/Sources/AudrenSDK/AudrenSDK.swift")
swift = swift_path.read_text(encoding="utf-8")
swift_redaction = """
// Secret-redacted string descriptions for sensitive key material (re-applied by scripts/build-mobile-sdks.sh)
extension FfiAudrenKeys: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiAudrenKeys(spendSk=<REDACTED>, spendPk=<32B>, nk=<REDACTED>, viewSk=<REDACTED>, viewPk=<32B>, address=\\(address))"
    }
    public var debugDescription: String { description }
}

extension FfiDefiSessionKeypair: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiDefiSessionKeypair(sessionIndex=\\(sessionIndex), secretSeed=<REDACTED>, pubkeyB58=\\(pubkeyB58))"
    }
    public var debugDescription: String { description }
}

extension FfiFullViewingKey: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiFullViewingKey(spendPk=<32B>, nk=<REDACTED>, viewSk=<REDACTED>, viewPk=<32B>)"
    }
    public var debugDescription: String { description }
}

extension FfiProveHoldingsParams: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiProveHoldingsParams(spendSk=<REDACTED>, storeJson=<REDACTED>, rootHistoryAccountData=<\\(rootHistoryAccountData.count)B>, programId=\\(String(describing: programId)), poolId=\\(poolId), mint=\\(mint), minThreshold=\\(minThreshold), verifierDomain=\\(verifierDomain), expiresAtUnix=\\(String(describing: expiresAtUnix)), omitNf1=\\(omitNf1), maxSubProofs=\\(maxSubProofs))"
    }
    public var debugDescription: String { description }
}

extension FfiEncryptedMemo: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiEncryptedMemo(tweak=<REDACTED>, blinding=<REDACTED>, stealthOwner=<\\(stealthOwner.count)B>, commitment=<\\(commitment.count)B>, memo106=<\\(memo106.count)B>)"
    }
    public var debugDescription: String { description }
}

extension FfiDynamicMemoPrep: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiDynamicMemoPrep(tweak=<REDACTED>, blinding=<REDACTED>, dynHead34=<\\(dynHead34.count)B>, dynMask72=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiDynamicDepositPrep: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiDynamicDepositPrep(stealthOwner=<\\(stealthOwner.count)B>, blinding=<REDACTED>, dynMemoHead34=<\\(dynMemoHead34.count)B>, dynMask72=<REDACTED>, dynamicMemoInput106=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiDecryptedMemo: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiDecryptedMemo(tweak=<REDACTED>, blinding=<REDACTED>, amount=\\(amount), mint=<\\(mint.count)B>, memoVersion=\\(memoVersion), memoFlags=\\(memoFlags), isDynamic=\\(isDynamic))"
    }
    public var debugDescription: String { description }
}

extension FfiDepositParams: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiDepositParams(programId=\\(programId), depositor=\\(depositor), poolId=\\(poolId), mint=\\(mint), laneId=\\(laneId), amount=\\(amount), blinding=<REDACTED>, memo106=<\\(memo106.count)B>)"
    }
    public var debugDescription: String { description }
}

extension FfiExecCtxHashParams: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiExecCtxHashParams(programId=\\(programId), poolId=\\(poolId), outLaneId=\\(outLaneId), escrowShard=\\(escrowShard), amountIn=\\(amountIn), minAmountOut=\\(minAmountOut), outBlinding=<REDACTED>, dynMask72=<REDACTED>, routerProg=\\(routerProg))"
    }
    public var debugDescription: String { description }
}

extension FfiExecViaEscrowParams: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiExecViaEscrowParams(programId=\\(programId), payer=\\(payer), poolId=\\(poolId), outLaneId=\\(outLaneId), escrowShard=\\(escrowShard), amountIn=\\(amountIn), minAmountOut=\\(minAmountOut), outBlinding=<REDACTED>, dynMask72=<REDACTED>, routerProg=\\(routerProg))"
    }
    public var debugDescription: String { description }
}

extension FfiIngestLanePagesResult: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiIngestLanePagesResult(storeJson=<REDACTED>, discoveredCount=\\(discoveredCount))"
    }
    public var debugDescription: String { description }
}

extension FfiIngestNullifierPagesResult: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiIngestNullifierPagesResult(storeJson=<REDACTED>, newlySpentCount=\\(newlySpentCount))"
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
        "FfiProveJoinSplitFromStoreParams(spendSk=<REDACTED>, storeJson=<REDACTED>, inputNotesCount=\\(inputNotes.count), outputsCount=\\(outputs.count), publicAssetMint=\\(String(describing: publicAssetMint)), publicAmountOut=\\(publicAmountOut), relayerFeeAmount=\\(relayerFeeAmount), omitNf1=\\(omitNf1), seed32=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiEncodeBearerNoteParams: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiEncodeBearerNoteParams(network=\\(network), poolId=\\(poolId), laneId=\\(laneId), leafIndex=\\(leafIndex), secret=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiDecodedBearerNote: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiDecodedBearerNote(token=<REDACTED>, version=\\(version), network=\\(network), poolId=\\(poolId), laneId=\\(laneId), leafIndex=\\(leafIndex), secret=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiPreparedBearerNote: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiPreparedBearerNote(stealthOwner=<\\(stealthOwner.count)B>, tweak=<REDACTED>, blinding=<REDACTED>, commitment=<\\(commitment.count)B>, memo106=<\\(memo106.count)B>, amount=\\(amount), mint=<\\(mint.count)B>)"
    }
    public var debugDescription: String { description }
}

extension FfiPreparedDynamicBearerDeposit: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiPreparedDynamicBearerDeposit(stealthOwner=<\\(stealthOwner.count)B>, tweak=<REDACTED>, blinding=<REDACTED>, dynMemoHead34=<\\(dynMemoHead34.count)B>, dynMask72=<REDACTED>, dynamicMemoInput106=<REDACTED>)"
    }
    public var debugDescription: String { description }
}

extension FfiInspectedBearerNote: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "FfiInspectedBearerNote(status=\\(status), network=\\(network), poolId=\\(poolId), laneId=\\(laneId), leafIndex=\\(leafIndex), mintB58=\\(mintB58), amount=\\(amount), paymentIdDisplay=\\(String(describing: paymentIdDisplay)), isDynamic=\\(isDynamic), nullifierPda=\\(nullifierPda), tweak=<REDACTED>, blinding=<REDACTED>)"
    }
    public var debugDescription: String { description }
}
"""
if "extension FfiAudrenKeys: CustomStringConvertible" not in swift:
    anchor = "// swiftlint:enable all"
    assert anchor in swift, "Missing swiftlint footer in AudrenSDK.swift"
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
