#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "[1/4] Building audren-ffi cdylib + uniffi-bindgen (release)..."
cargo +1.97.1 build -p audren-ffi --release
cargo +1.97.1 build -p audren-ffi --features bindgen-cli --bin uniffi-bindgen --release

LIB_EXT="so"
if [[ "$(uname -s)" == "Darwin" ]]; then
  LIB_EXT="dylib"
fi
LIB_PATH="$ROOT/target/release/libaudren_ffi.${LIB_EXT}"

echo "[2/4] Generating Swift bindings (AudrenSDK)..."
TMP_SWIFT="$(mktemp -d)"
trap 'rm -rf "$TMP_SWIFT"' EXIT
"$ROOT/target/release/uniffi-bindgen" generate \
  --library "$LIB_PATH" \
  --language swift \
  --config "$ROOT/crates/audren-ffi/uniffi.toml" \
  --out-dir "$TMP_SWIFT"
mkdir -p "$ROOT/packages/swift/Sources/AudrenFFI/include" "$ROOT/packages/swift/Sources/AudrenSDK"
cp "$TMP_SWIFT/audren_ffiFFI.h" "$ROOT/packages/swift/Sources/AudrenFFI/include/"
cp "$TMP_SWIFT/audren_ffiFFI.modulemap" "$ROOT/packages/swift/Sources/AudrenFFI/include/module.modulemap"
cp "$TMP_SWIFT/AudrenSDK.swift" "$ROOT/packages/swift/Sources/AudrenSDK/"

echo "[3/4] Generating Kotlin bindings (xyz.audren.sdk)..."
mkdir -p "$ROOT/packages/kotlin/src/main/kotlin"
"$ROOT/target/release/uniffi-bindgen" generate \
  --library "$LIB_PATH" \
  --language kotlin \
  --config "$ROOT/crates/audren-ffi/uniffi.toml" \
  --out-dir "$ROOT/packages/kotlin/src/main/kotlin"

echo "[4/4] Mobile bindings regenerated cleanly."
