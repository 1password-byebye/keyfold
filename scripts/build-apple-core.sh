#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CORE_DIR="$ROOT_DIR/core"
OUT_XCF="$ROOT_DIR/apps/apple/Frameworks/KeyfoldCoreFFI.xcframework"
HEADERS_DIR="$CORE_DIR/ffi/include"

MAC_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --mac-only) MAC_ONLY=1 ;;
    *)
      echo "Unknown option: $arg (supported: --mac-only)" >&2
      exit 1
      ;;
  esac
done

CARGO_FLAGS=(--release --locked)
if [ "${KEYFOLD_CARGO_OFFLINE:-0}" = "1" ]; then
  CARGO_FLAGS+=(--offline)
fi

if [ "$MAC_ONLY" -eq 1 ]; then
  echo "==> Building keyfold-ffi for macOS (arm64)..."
  (
    cd "$CORE_DIR"
    cargo build "${CARGO_FLAGS[@]}" -p keyfold-ffi --target aarch64-apple-darwin
  )

  rm -rf "$OUT_XCF"
  mkdir -p "$(dirname "$OUT_XCF")"

  echo "==> Creating macOS-only XCFramework at $OUT_XCF..."
  xcodebuild -create-xcframework \
    -library "$CORE_DIR/target/aarch64-apple-darwin/release/libkeyfold_ffi.a" -headers "$HEADERS_DIR" \
    -output "$OUT_XCF"
else
  echo "==> Building keyfold-ffi for macOS (arm64), iOS Simulator (arm64), and iOS Device (arm64)..."
  (
    cd "$CORE_DIR"
    cargo build "${CARGO_FLAGS[@]}" -p keyfold-ffi --target aarch64-apple-darwin
    cargo build "${CARGO_FLAGS[@]}" -p keyfold-ffi --target aarch64-apple-ios-sim
    cargo build "${CARGO_FLAGS[@]}" -p keyfold-ffi --target aarch64-apple-ios
  )

  rm -rf "$OUT_XCF"
  mkdir -p "$(dirname "$OUT_XCF")"

  echo "==> Creating XCFramework at $OUT_XCF..."
  xcodebuild -create-xcframework \
    -library "$CORE_DIR/target/aarch64-apple-darwin/release/libkeyfold_ffi.a" -headers "$HEADERS_DIR" \
    -library "$CORE_DIR/target/aarch64-apple-ios-sim/release/libkeyfold_ffi.a" -headers "$HEADERS_DIR" \
    -library "$CORE_DIR/target/aarch64-apple-ios/release/libkeyfold_ffi.a" -headers "$HEADERS_DIR" \
    -output "$OUT_XCF"
fi

echo "==> Done: $OUT_XCF"
