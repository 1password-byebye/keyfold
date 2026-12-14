#!/usr/bin/env bash
set -euo pipefail

# For the Rust desktop preview. Use the in-app installer for the native Swift Mac app.
# Build and install the Keyfold Rust Native Messaging Host (`app.keyfold.native_host`)
# for Chrome / Chromium / Brave / Arc / Edge on macOS & Linux.
#
# Usage:
#   ./scripts/install-chrome-native-host.sh <CHROME_EXTENSION_ID>
#
# Find <CHROME_EXTENSION_ID> at chrome://extensions after loading `apps/browser/chrome/`.

if [ "$#" -lt 1 ]; then
    echo "Usage: $0 <CHROME_EXTENSION_ID>" >&2
    echo "Example: $0 abcdefghijklmnopqrstuvwxyzabcdef" >&2
    exit 1
fi

EXT_ID="$1"
if ! printf '%s' "${EXT_ID}" | grep -Eq '^[a-p]{32}$'; then
    echo "ERROR: Invalid Chrome Extension ID '${EXT_ID}' (expected 32 lowercase characters a-p)." >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CORE_DIR="${ROOT_DIR}/core"

echo "==> Building release keyfold-native-host..."
(
    cd "${CORE_DIR}"
    cargo build --release -p keyfold-native-host
)

BIN_SRC="${CORE_DIR}/target/release/keyfold-native-host"
INSTALL_BIN_DIR="${HOME}/.local/bin"
mkdir -p "${INSTALL_BIN_DIR}"
BIN_DST="${INSTALL_BIN_DIR}/keyfold-native-host"
cp "${BIN_SRC}" "${BIN_DST}"
chmod 0755 "${BIN_DST}"

HOST_NAME="app.keyfold.native_host"
MANIFEST_JSON=$(cat <<EOF
{
  "name": "${HOST_NAME}",
  "description": "Keyfold E2E Encrypted Native Messaging Host (ECDH P-256 + HKDF-SHA-256 + AES-256-GCM)",
  "path": "${BIN_DST}",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://${EXT_ID}/"
  ]
}
EOF
)

install_manifest() {
    local dir="$1"
    mkdir -p "${dir}"
    printf '%s\n' "${MANIFEST_JSON}" > "${dir}/${HOST_NAME}.json"
    chmod 0644 "${dir}/${HOST_NAME}.json"
    echo "✓ Installed Native Messaging manifest: ${dir}/${HOST_NAME}.json"
}

OS="$(uname -s)"
if [ "${OS}" = "Darwin" ]; then
    install_manifest "${HOME}/Library/Application Support/Google/Chrome/NativeMessagingHosts"
    install_manifest "${HOME}/Library/Application Support/Chromium/NativeMessagingHosts"
    install_manifest "${HOME}/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"
    install_manifest "${HOME}/Library/Application Support/Microsoft Edge/NativeMessagingHosts"
    install_manifest "${HOME}/Library/Application Support/Arc/User Data/NativeMessagingHosts"
else
    install_manifest "${HOME}/.config/google-chrome/NativeMessagingHosts"
    install_manifest "${HOME}/.config/chromium/NativeMessagingHosts"
    install_manifest "${HOME}/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts"
    install_manifest "${HOME}/.config/microsoft-edge/NativeMessagingHosts"
fi

echo ""
echo "Done! Reload the Keyfold Chrome extension to establish an encrypted KFNM1 session."
