#!/usr/bin/env bash
set -euo pipefail

# Build Keyfold for macOS (arm64) as a self-contained direct-distribution DMG with
# BOTH the browser extension AND the `kfold` CLI bundled inside `Keyfold.app`.
#
# macOS distributes directly via DMG (not Mac App Store) so `kfold` runs unsandboxed in
# the user's shell while communicating with Keyfold.app over the encrypted `KFCLI1`
# relay (`KeyfoldMac --cli-relay`).
#
# Optional environment variables:
#   KEYFOLD_REBUILD_CORE=1                Rebuild macOS arm64 KeyfoldCoreFFI.xcframework first
#   KEYFOLD_CARGO_OFFLINE=1               Pass --offline to cargo
#   KEYFOLD_VERSION=1.0.0                 Override CFBundleShortVersionString (MARKETING_VERSION)
#   KEYFOLD_BUILD_NUMBER=42               Override CFBundleVersion (CURRENT_PROJECT_VERSION)
#   KEYFOLD_DMG_PATH=/path/to/out.dmg     Override output DMG path
#   KEYFOLD_MAC_SIGN_IDENTITY="Developer ID Application: ..."
#   KEYFOLD_APPLE_TEAM_ID="K92KF5CD2Z"    Team prefix used when expanding profile entitlements
#   KEYFOLD_MAC_PROVISION_PROFILE=/path/to/app.provisionprofile
#   KEYFOLD_MAC_AUTOFILL_PROVISION_PROFILE=/path/to/autofill.provisionprofile
#   KEYFOLD_NOTARY_KEY_PATH=/path/to/AuthKey.p8
#   KEYFOLD_NOTARY_KEY_ID="..."
#   KEYFOLD_NOTARY_ISSUER_ID="..."

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CORE_DIR="$ROOT_DIR/core"
APPLE_DIR="$ROOT_DIR/apps/apple"
OUT_DIR="$ROOT_DIR/dist/macos"
BUILD_DIR="$OUT_DIR/build"
STAGE_DIR="$OUT_DIR/dmg-stage"
DMG_PATH="${KEYFOLD_DMG_PATH:-$OUT_DIR/Keyfold-macOS-arm64.dmg}"
SIGN_IDENTITY="${KEYFOLD_MAC_SIGN_IDENTITY:-}"
TEAM_ID="${KEYFOLD_APPLE_TEAM_ID:-K92KF5CD2Z}"
APP_PROFILE="${KEYFOLD_MAC_PROVISION_PROFILE:-}"
AUTOFILL_PROFILE="${KEYFOLD_MAC_AUTOFILL_PROVISION_PROFILE:-}"

CARGO_FLAGS=(--release --locked)
if [ "${KEYFOLD_CARGO_OFFLINE:-0}" = "1" ]; then
  CARGO_FLAGS+=(--offline)
fi

if [ "${KEYFOLD_REBUILD_CORE:-0}" = "1" ]; then
  echo "==> [0/4] Rebuilding Rust KeyfoldCoreFFI.xcframework (macOS arm64)..."
  "$ROOT_DIR/scripts/build-apple-core.sh" --mac-only
fi

echo "==> [1/4] Building kfold CLI (release, aarch64-apple-darwin)..."
(
  cd "$CORE_DIR"
  cargo build "${CARGO_FLAGS[@]}" -p keyfold-cli --bin kfold --target aarch64-apple-darwin
)
KF_BIN="$CORE_DIR/target/aarch64-apple-darwin/release/kfold"
test -x "$KF_BIN"

echo "==> [2/4] Building KeyfoldMac.app (Release) with bundled browser extension & kfold CLI..."
rm -rf "$BUILD_DIR" "$STAGE_DIR"
mkdir -p "$(dirname "$DMG_PATH")" "$OUT_DIR" "$STAGE_DIR"

XCODE_ARGS=(
  -project "$APPLE_DIR/Keyfold.xcodeproj"
  -scheme KeyfoldMac
  -configuration Release
  -sdk macosx
  ARCHS=arm64
  ONLY_ACTIVE_ARCH=YES
  SYMROOT="$BUILD_DIR"
  KEYFOLD_CLI_BIN="$KF_BIN"
  CODE_SIGNING_ALLOWED=NO
)

if [ -n "${KEYFOLD_VERSION:-}" ]; then
  # Apple CFBundleShortVersionString expects numeric dotted version (strip -beta.1 suffix if any).
  SHORT_VER="${KEYFOLD_VERSION#v}"
  SHORT_VER="${SHORT_VER%%-*}"
  XCODE_ARGS+=("MARKETING_VERSION=$SHORT_VER")
fi

if [ -n "${KEYFOLD_BUILD_NUMBER:-}" ]; then
  XCODE_ARGS+=("CURRENT_PROJECT_VERSION=$KEYFOLD_BUILD_NUMBER")
fi

xcodebuild "${XCODE_ARGS[@]}" build

APP_SRC="$BUILD_DIR/Release/KeyfoldMac.app"
test -d "$APP_SRC"
test -x "$APP_SRC/Contents/Resources/bin/kfold"
test -d "$APP_SRC/Contents/XPCServices/KeyfoldMacCLIInstaller.xpc"
test -f "$APP_SRC/Contents/Resources/Browser/Keyfold/manifest.json"

echo "==> [3/4] Preparing & signing Keyfold.app..."
APP_DEST="$STAGE_DIR/Keyfold.app"
cp -R "$APP_SRC" "$APP_DEST"
ln -s /Applications "$STAGE_DIR/Applications"

sign_app_for_direct_distribution() {
  local work
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' RETURN

  local kf_dest="$APP_DEST/Contents/Resources/bin/kfold"
  local cli_installer="$APP_DEST/Contents/XPCServices/KeyfoldMacCLIInstaller.xpc"
  local autofill_appex="$APP_DEST/Contents/PlugIns/KeyfoldMacAutoFill.appex"

  if [ -n "$SIGN_IDENTITY" ]; then
    echo "  • Signing with Developer ID identity: $SIGN_IDENTITY"

    # 1. Sign the unsandboxed kfold CLI and its installer service with Hardened Runtime + secure timestamp.
    codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$kf_dest"
    codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$cli_installer"

    if [ -n "$APP_PROFILE" ] && [ -f "$APP_PROFILE" ]; then
      echo "  • Embedding Developer ID provisioning profile(s) with full App Group / AutoFill entitlements..."
      cp "$APP_PROFILE" "$APP_DEST/Contents/embedded.provisionprofile"

      local app_ent="$work/KeyfoldMac.entitlements"
      sed \
        -e "s|\$(TeamIdentifierPrefix)|${TEAM_ID}.|g" \
        -e "s|\$(AppIdentifierPrefix)|${TEAM_ID}.|g" \
        -e "s|\$(KEYFOLD_ID_SUFFIX)||g" \
        "$APPLE_DIR/KeyfoldMac/App/KeyfoldMac.entitlements" > "$app_ent"
      /usr/libexec/PlistBuddy -c "Add :com.apple.application-identifier string ${TEAM_ID}.app.keyfold" "$app_ent"
      /usr/libexec/PlistBuddy -c "Add :com.apple.developer.team-identifier string ${TEAM_ID}" "$app_ent"

      if [ -d "$autofill_appex" ]; then
        if [ -n "$AUTOFILL_PROFILE" ] && [ -f "$AUTOFILL_PROFILE" ]; then
          cp "$AUTOFILL_PROFILE" "$autofill_appex/Contents/embedded.provisionprofile"
          local ext_ent="$work/KeyfoldMacAutoFill.entitlements"
          sed \
            -e "s|\$(TeamIdentifierPrefix)|${TEAM_ID}.|g" \
            -e "s|\$(AppIdentifierPrefix)|${TEAM_ID}.|g" \
            -e "s|\$(KEYFOLD_ID_SUFFIX)||g" \
            "$APPLE_DIR/KeyfoldMac/AutoFillExtension/KeyfoldMacAutoFill.entitlements" > "$ext_ent"
          /usr/libexec/PlistBuddy -c "Add :com.apple.application-identifier string ${TEAM_ID}.app.keyfold.autofill" "$ext_ent"
          /usr/libexec/PlistBuddy -c "Add :com.apple.developer.team-identifier string ${TEAM_ID}" "$ext_ent"
          codesign --force --options runtime --timestamp --entitlements "$ext_ent" --sign "$SIGN_IDENTITY" "$autofill_appex"
        else
          echo "  • AutoFill provisioning profile not provided; omitting embedded AutoFill extension for direct DMG."
          rm -rf "$autofill_appex"
        fi
      fi

      codesign --force --options runtime --timestamp --entitlements "$app_ent" --sign "$SIGN_IDENTITY" "$APP_DEST"
    else
      echo "  • No provisioning profiles supplied; signing direct DMG with Hardened Runtime sandbox entitlements."
      if [ -d "$autofill_appex" ]; then
        # Credential Provider Extension requires a Developer ID provisioning profile to run;
        # omit it when signing without profiles so AMFI/Gatekeeper validation stays strictly clean.
        rm -rf "$autofill_appex"
      fi

      local direct_ent="$work/KeyfoldMacDirect.entitlements"
      cat > "$direct_ent" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.app-sandbox</key>
    <true/>
    <key>com.apple.security.network.client</key>
    <true/>
    <key>com.apple.security.network.server</key>
    <true/>
    <key>com.apple.security.files.user-selected.read-write</key>
    <true/>
</dict>
</plist>
EOF
      codesign --force --options runtime --timestamp --entitlements "$direct_ent" --sign "$SIGN_IDENTITY" "$APP_DEST"
    fi

    codesign --verify --deep --strict --verbose=2 "$APP_DEST"
  else
    echo "  • KEYFOLD_MAC_SIGN_IDENTITY not set; applying clean ad-hoc signature (arm64 compatible)."
    codesign --force --sign - "$kf_dest"
    codesign --force --sign - "$cli_installer"
    if [ -d "$autofill_appex" ]; then
      codesign --force --sign - "$autofill_appex"
    fi
    codesign --force --sign - "$APP_DEST"
    codesign --verify --deep --strict "$APP_DEST"
  fi
}

sign_app_for_direct_distribution

# Verify bundled kfold executes cleanly and browser extension payload is present.
BUNDLED_VER="$("$APP_DEST/Contents/Resources/bin/kfold" --version)"
echo "  ✓ Verified bundled CLI: $BUNDLED_VER"
echo "  ✓ Verified bundled browser extension: $APP_DEST/Contents/Resources/Browser/Keyfold/manifest.json"

echo "==> [4/4] Creating compressed DMG at $DMG_PATH..."
rm -f "$DMG_PATH"
hdiutil create \
  -volname "Keyfold" \
  -srcfolder "$STAGE_DIR" \
  -ov \
  -format UDZO \
  "$DMG_PATH"

rm -rf "$STAGE_DIR"

if [ -n "$SIGN_IDENTITY" ]; then
  echo "==> Signing DMG..."
  codesign --force --timestamp --sign "$SIGN_IDENTITY" "$DMG_PATH"

  if [ -n "${KEYFOLD_NOTARY_KEY_PATH:-}" ] && [ -n "${KEYFOLD_NOTARY_KEY_ID:-}" ] && [ -n "${KEYFOLD_NOTARY_ISSUER_ID:-}" ]; then
    echo "==> Submitting DMG for Apple Notarization..."
    xcrun notarytool submit "$DMG_PATH" \
      --key "$KEYFOLD_NOTARY_KEY_PATH" \
      --key-id "$KEYFOLD_NOTARY_KEY_ID" \
      --issuer "$KEYFOLD_NOTARY_ISSUER_ID" \
      --wait
    echo "==> Stapling notarization ticket to DMG..."
    xcrun stapler staple "$DMG_PATH"
    xcrun stapler validate "$DMG_PATH"
  else
    echo "  • Skipping notarization (KEYFOLD_NOTARY_* not configured)."
  fi
fi

echo ""
echo "✓ Keyfold macOS DMG ready: $DMG_PATH ($(ls -lh "$DMG_PATH" | awk '{print $5}'))"
echo "  Includes: Keyfold.app + bundled browser extension + bundled CLI at Keyfold.app/Contents/Resources/bin/kfold"
