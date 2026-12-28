#!/usr/bin/env bash
set -euo pipefail

# Build reproducible, zero-dependency static Synology DSM 7.x SPK packages
# for x86_64 (Intel/AMD Synology NAS) and armv8 (ARM64 Synology NAS).

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SYNCD_DIR="${ROOT_DIR}/server/syncd"
SPK_SRC_DIR="${ROOT_DIR}/deploy/synology/spk"
OUT_DIR="${ROOT_DIR}/dist/synology"
VERSION="${KEYFOLD_SPK_VERSION:-0.1.0-0003}"
# The console shows KEYFOLD_VERSION and compares KEYFOLD_BUILD_NUMBER with newer releases.
export KEYFOLD_SPK_VERSION="${VERSION}" KEYFOLD_VERSION="${KEYFOLD_VERSION:-${VERSION}}"
TARGETS=("${@:-x86_64 armv8}")
if [ "$#" -gt 0 ]; then
    TARGETS=("$@")
else
    TARGETS=("x86_64" "armv8")
fi

mkdir -p "${OUT_DIR}"

# Prevent macOS tar from embedding AppleDouble ._ resource fork files into DSM SPKs.
export COPYFILE_DISABLE=1

md5_of_file() {
    if command -v md5sum >/dev/null 2>&1; then
        md5sum "$1" | awk '{print $1}'
    else
        md5 -q "$1"
    fi
}

sha256_of_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

CARGO_FLAGS=(--release --locked)
if [ "${KEYFOLD_CARGO_OFFLINE:-0}" = "1" ]; then
    CARGO_FLAGS+=(--offline)
fi

build_binary() {
    local dsm_arch="$1"
    local rust_target="$2"
    local out_bin="$3"

    echo "==> Building static Rust keyfold-syncd for Synology ${dsm_arch} (${rust_target})..."
    if command -v cargo-zigbuild >/dev/null 2>&1; then
        rustup target add "${rust_target}" >/dev/null 2>&1 || true
        (
            cd "${SYNCD_DIR}"
            cargo zigbuild "${CARGO_FLAGS[@]}" --target "${rust_target}"
        )
        cp "${SYNCD_DIR}/target/${rust_target}/release/keyfold-syncd" "${out_bin}"
    elif command -v docker >/dev/null 2>&1; then
        local docker_plat="linux/amd64"
        if [ "${dsm_arch}" = "armv8" ]; then
            docker_plat="linux/arm64"
        fi
        docker run --rm --platform "${docker_plat}" \
            -e KEYFOLD_SPK_VERSION -e KEYFOLD_VERSION -e KEYFOLD_BUILD_NUMBER \
            -v "${SYNCD_DIR}:/src" -w /src rust:1.88-alpine \
            sh -c "apk add --no-cache musl-dev >/dev/null && cargo build --release --locked && cp target/release/keyfold-syncd /src/target/keyfold-syncd-${dsm_arch}"
        mv "${SYNCD_DIR}/target/keyfold-syncd-${dsm_arch}" "${out_bin}"
    else
        echo "ERROR: Install cargo-zigbuild + zig OR Docker to cross-compile Linux musl binaries." >&2
        exit 1
    fi
    chmod 0755 "${out_bin}"
}

tar_posix() {
    if tar --version 2>/dev/null | grep -qi "GNU tar"; then
        tar --format=ustar --owner=0 --group=0 "$@"
    else
        tar --format ustar --uid 0 --gid 0 --uname root --gname root "$@"
    fi
}

pack_spk() {
    local dsm_arch="$1"
    local rust_target="$2"

    local work
    work="$(mktemp -d)"
    trap 'rm -rf "${work}"' RETURN

    local pkg_stage="${work}/pkg_root"
    local spk_stage="${work}/spk_root"
    mkdir -p "${pkg_stage}/bin" "${spk_stage}"

    # 1. Compile static binary
    build_binary "${dsm_arch}" "${rust_target}" "${pkg_stage}/bin/keyfold-syncd"

    # 2. Copy the DSM hook, port definition and UI files into package payload
    cp "${SPK_SRC_DIR}/package/bin/dsm-hook" "${pkg_stage}/bin/"
    chmod 0755 "${pkg_stage}/bin/dsm-hook"
    cp -R "${SPK_SRC_DIR}/package/conf" "${pkg_stage}/conf"
    cp -R "${SPK_SRC_DIR}/package/ui" "${pkg_stage}/ui"

    # 3. Create package.tgz (clean POSIX format, root:root ownership inside tar)
    (
        cd "${pkg_stage}"
        tar_posix -czf "${spk_stage}/package.tgz" bin conf ui
    )

    local extract_kb
    extract_kb="$(du -sk "${pkg_stage}" | awk '{print $1}')"
    local pkg_md5
    pkg_md5="$(md5_of_file "${spk_stage}/package.tgz")"

    # 4. Assemble SPK outer metadata, least-privilege conf, scripts, wizards, and icons
    cp "${SPK_SRC_DIR}/PACKAGE_ICON.PNG" "${spk_stage}/"
    cp "${SPK_SRC_DIR}/PACKAGE_ICON_256.PNG" "${spk_stage}/"
    cp -R "${SPK_SRC_DIR}/conf" "${spk_stage}/conf"
    cp -R "${SPK_SRC_DIR}/scripts" "${spk_stage}/scripts"
    cp -R "${SPK_SRC_DIR}/WIZARD_UIFILES" "${spk_stage}/WIZARD_UIFILES"
    chmod 0755 "${spk_stage}/scripts/"*

    sed \
        -e "s|@VERSION@|${VERSION}|g" \
        -e "s|@ARCH@|${dsm_arch}|g" \
        -e "s|@EXTRACTSIZE@|${extract_kb}|g" \
        -e "s|@CHECKSUM@|${pkg_md5}|g" \
        "${SPK_SRC_DIR}/INFO.tmpl" > "${spk_stage}/INFO"

    # 5. Pack final .spk (uncompressed POSIX tar per Synology DSM Package Toolkit spec)
    local spk_name="keyfold-sync-${VERSION}-${dsm_arch}.spk"
    local spk_path="${OUT_DIR}/${spk_name}"
    (
        cd "${spk_stage}"
        tar_posix -cf "${spk_path}" \
            INFO \
            PACKAGE_ICON.PNG \
            PACKAGE_ICON_256.PNG \
            package.tgz \
            conf \
            scripts \
            WIZARD_UIFILES
    )

    local sha
    sha="$(sha256_of_file "${spk_path}")"
    echo "✓ Built ${spk_path} ($(ls -lh "${spk_path}" | awk '{print $5}'), sha256=${sha})"
}

for arch in "${TARGETS[@]}"; do
    case "${arch}" in
        x86_64) pack_spk "x86_64" "x86_64-unknown-linux-musl" ;;
        armv8)  pack_spk "armv8"  "aarch64-unknown-linux-musl" ;;
        *)
            echo "Unsupported Synology arch: ${arch} (use x86_64 or armv8)" >&2
            exit 1
            ;;
    esac
done

(
    cd "${OUT_DIR}"
    rm -f SHA256SUMS.txt
    for f in *.spk; do
        [ -f "$f" ] || continue
        printf '%s  %s\n' "$(sha256_of_file "$f")" "$f" >> SHA256SUMS.txt
    done
)

echo "Done! Synology SPK artifacts written to ${OUT_DIR}/"
