#!/usr/bin/env bash
set -euo pipefail

# Build Keyfold for macOS (arm64) as a self-contained DMG with both the
# browser extension AND the `kf` CLI bundled inside `Keyfold.app/Contents/Resources/bin/kf`.
#
# macOS distributes via DMG (not Mac App Store) so `kf` runs unsandboxed in the
# user's shell while communicating with the sandboxed Keyfold desktop host over
# the encrypted `KFCLI1` relay (`KeyfoldMac --cli-relay`).

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CORE_DIR="$ROOT_DIR/core"
APPLE_DIR="$ROOT_DIR/apps/apple"
OUT_DIR="$ROOT_DIR/dist/macos"
BUILD_DIR="$OUT_DIR/build"
STAGE_DIR="$OUT_DIR/dmg-stage"
DMG_PATH="$OUT_DIR/Keyfold-macOS-arm64.dmg"
SIGN_IDENTITY="${KEYFOLD_MAC_SIGN_IDENTITY:-}"

echo "==> [1/4] Building kf CLI (release, aarch64-apple-darwin)..."
(
  cd "$CORE_DIR"
  cargo build --release --offline -p keyfold-cli --bin kf --target aarch64-apple-darwin
)
KF_BIN="$CORE_DIR/target/aarch64-apple-darwin/release/kf"
test -x "$KF_BIN"

echo "==> [2/4] Building KeyfoldMac.app (Release) with bundled kf CLI..."
rm -rf "$BUILD_DIR" "$STAGE_DIR"
mkdir -p "$OUT_DIR" "$STAGE_DIR"

XCODE_ARGS=(
  -project "$APPLE_DIR/Keyfold.xcodeproj"
  -scheme KeyfoldMac
  -configuration Release
  -sdk macosx
  ARCHS=arm64
  ONLY_ACTIVE_ARCH=YES
  SYMROOT="$BUILD_DIR"
  KEYFOLD_CLI_BIN="$KF_BIN"
)

if [ -n "$SIGN_IDENTITY" ]; then
  XCODE_ARGS+=(CODE_SIGNING_ALLOWED=YES CODE_SIGN_STYLE=Manual "CODE_SIGN_IDENTITY=$SIGN_IDENTITY")
else
  XCODE_ARGS+=(CODE_SIGNING_ALLOWED=NO)
fi

xcodebuild "${XCODE_ARGS[@]}" build

APP_SRC="$BUILD_DIR/Release/KeyfoldMac.app"
test -d "$APP_SRC"
test -x "$APP_SRC/Contents/Resources/bin/kf"

echo "==> [3/4] Preparing DMG staging folder..."
APP_DEST="$STAGE_DIR/Keyfold.app"
cp -R "$APP_SRC" "$APP_DEST"
ln -s /Applications "$STAGE_DIR/Applications"

# Verify bundled kf executes cleanly
BUNDLED_VER="$("$APP_DEST/Contents/Resources/bin/kf" --version)"
echo "  ✓ Verified bundled CLI: $BUNDLED_VER"

echo "==> [4/4] Creating compressed DMG at $DMG_PATH..."
rm -f "$DMG_PATH"
hdiutil create \
  -volname "Keyfold" \
  -srcfolder "$STAGE_DIR" \
  -ov \
  -format UDZO \
  "$DMG_PATH"

rm -rf "$STAGE_DIR"

echo ""
echo "✓ Keyfold macOS DMG ready: $DMG_PATH"
echo "  Includes: Keyfold.app + bundled CLI at Keyfold.app/Contents/Resources/bin/kf"
