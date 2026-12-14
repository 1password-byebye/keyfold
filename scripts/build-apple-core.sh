#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CORE_DIR="$ROOT_DIR/core"
OUT_XCF="$ROOT_DIR/apps/apple/Frameworks/KeyfoldCoreFFI.xcframework"
HEADERS_DIR="$CORE_DIR/ffi/include"

echo "==> Building keyfold-ffi for macOS (arm64), iOS Simulator (arm64), and iOS Device (arm64)..."
(
  cd "$CORE_DIR"
  cargo build --release --offline -p keyfold-ffi --target aarch64-apple-darwin
  cargo build --release --offline -p keyfold-ffi --target aarch64-apple-ios-sim
  cargo build --release --offline -p keyfold-ffi --target aarch64-apple-ios
)

rm -rf "$OUT_XCF"
mkdir -p "$(dirname "$OUT_XCF")"

echo "==> Creating XCFramework at $OUT_XCF..."
xcodebuild -create-xcframework \
  -library "$CORE_DIR/target/aarch64-apple-darwin/release/libkeyfold_ffi.a" -headers "$HEADERS_DIR" \
  -library "$CORE_DIR/target/aarch64-apple-ios-sim/release/libkeyfold_ffi.a" -headers "$HEADERS_DIR" \
  -library "$CORE_DIR/target/aarch64-apple-ios/release/libkeyfold_ffi.a" -headers "$HEADERS_DIR" \
  -output "$OUT_XCF"

echo "==> Done: $OUT_XCF"
