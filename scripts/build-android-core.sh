#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CORE_DIR="$ROOT_DIR/core"
ANDROID_NATIVE_DIR="$ROOT_DIR/apps/android/app/src/main/cpp/prebuilt"
HOST_JNI_OUT="$ROOT_DIR/apps/android/app/build/host-jni"
HEADERS_SRC="$CORE_DIR/ffi/include/keyfold_ffi.h"

CARGO_FLAGS=(--release --locked)
if [ "${KEYFOLD_CARGO_OFFLINE:-0}" = "1" ]; then
  CARGO_FLAGS+=(--offline)
fi

find_ndk() {
  local candidates=(
    "${ANDROID_NDK_HOME:-}"
    "${ANDROID_NDK_ROOT:-}"
    "${ANDROID_HOME:-}/ndk/28.1.13356709"
    "${ANDROID_SDK_ROOT:-}/ndk/28.1.13356709"
    "$HOME/Library/Android/sdk/ndk/28.1.13356709"
    "/usr/local/lib/android/sdk/ndk/28.1.13356709"
  )
  for c in "${candidates[@]}"; do
    if [[ -n "$c" && -d "$c/toolchains/llvm/prebuilt" ]]; then
      echo "$c"
      return 0
    fi
  done

  local sdk_roots=(
    "${ANDROID_HOME:-}"
    "${ANDROID_SDK_ROOT:-}"
    "$HOME/Library/Android/sdk"
    "/usr/local/lib/android/sdk"
  )
  for root in "${sdk_roots[@]}"; do
    if [[ -n "$root" && -d "$root/ndk" ]]; then
      local latest
      latest="$(find "$root/ndk" -maxdepth 1 -mindepth 1 -type d 2>/dev/null | sort | tail -n 1 || true)"
      if [[ -n "$latest" && -d "$latest/toolchains/llvm/prebuilt" ]]; then
        echo "$latest"
        return 0
      fi
    fi
  done
  return 1
}

NDK_HOME="$(find_ndk || true)"
if [[ -z "$NDK_HOME" || ! -d "$NDK_HOME" ]]; then
  echo "ERROR: Android NDK not found. Set ANDROID_NDK_HOME or ANDROID_HOME." >&2
  exit 1
fi

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
TOOLCHAIN=""
case "$HOST_OS" in
  Darwin)
    for tag in darwin-arm64 darwin-x86_64; do
      if [[ -d "$NDK_HOME/toolchains/llvm/prebuilt/$tag" ]]; then
        TOOLCHAIN="$NDK_HOME/toolchains/llvm/prebuilt/$tag"
        break
      fi
    done
    ;;
  Linux)
    if [[ -d "$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64" ]]; then
      TOOLCHAIN="$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64"
    fi
    ;;
esac

if [[ -z "$TOOLCHAIN" || ! -d "$TOOLCHAIN" ]]; then
  echo "ERROR: Could not locate NDK LLVM prebuilt toolchain under $NDK_HOME for $HOST_OS/$HOST_ARCH." >&2
  exit 1
fi

echo "==> Using NDK toolchain: $TOOLCHAIN"

export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/bin/aarch64-linux-android26-clang"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$TOOLCHAIN/bin/x86_64-linux-android26-clang"
export CC_aarch64_linux_android="$TOOLCHAIN/bin/aarch64-linux-android26-clang"
export CC_x86_64_linux_android="$TOOLCHAIN/bin/x86_64-linux-android26-clang"
export AR_aarch64_linux_android="$TOOLCHAIN/bin/llvm-ar"
export AR_x86_64_linux_android="$TOOLCHAIN/bin/llvm-ar"

echo "==> Building keyfold-ffi static libraries for Android (arm64-v8a, x86_64)..."
(
  cd "$CORE_DIR"
  cargo build "${CARGO_FLAGS[@]}" -p keyfold-ffi --target aarch64-linux-android
  cargo build "${CARGO_FLAGS[@]}" -p keyfold-ffi --target x86_64-linux-android
)

mkdir -p "$ANDROID_NATIVE_DIR/arm64-v8a" "$ANDROID_NATIVE_DIR/x86_64" "$ANDROID_NATIVE_DIR/include"
cp "$HEADERS_SRC" "$ANDROID_NATIVE_DIR/include/keyfold_ffi.h"
cp "$CORE_DIR/target/aarch64-linux-android/release/libkeyfold_ffi.a" "$ANDROID_NATIVE_DIR/arm64-v8a/libkeyfold_ffi.a"
cp "$CORE_DIR/target/x86_64-linux-android/release/libkeyfold_ffi.a" "$ANDROID_NATIVE_DIR/x86_64/libkeyfold_ffi.a"

# Build host JNI shared library unless KEYFOLD_SKIP_HOST_JNI=1, so `./gradlew testDebugUnitTest`
# runs against the REAL compiled Rust core on the JVM!
JNI_C="$ROOT_DIR/apps/android/app/src/main/cpp/keyfold_jni.c"
if [[ "${KEYFOLD_SKIP_HOST_JNI:-0}" != "1" && -f "$JNI_C" ]]; then
  if [[ "$HOST_OS" == "Darwin" ]]; then
    HOST_RUST_TARGET="aarch64-apple-darwin"
    if [[ "$HOST_ARCH" == "x86_64" ]]; then
      HOST_RUST_TARGET="x86_64-apple-darwin"
    fi
    JAVA_HOME_DIR="${JAVA_HOME:-$(/usr/libexec/java_home 2>/dev/null || true)}"
    if [[ -n "$JAVA_HOME_DIR" && -d "$JAVA_HOME_DIR/include" ]]; then
      echo "==> Building host macOS keyfold-ffi ($HOST_RUST_TARGET) and JNI library..."
      (cd "$CORE_DIR" && cargo build "${CARGO_FLAGS[@]}" -p keyfold-ffi --target "$HOST_RUST_TARGET")
      mkdir -p "$HOST_JNI_OUT"
      clang -shared -fPIC -O2 \
        -I"$JAVA_HOME_DIR/include" \
        -I"$JAVA_HOME_DIR/include/darwin" \
        -I"$ANDROID_NATIVE_DIR/include" \
        "$JNI_C" \
        "$CORE_DIR/target/$HOST_RUST_TARGET/release/libkeyfold_ffi.a" \
        -framework Security -framework CoreFoundation \
        -o "$HOST_JNI_OUT/libkeyfold_jni.dylib"
    fi
  elif [[ "$HOST_OS" == "Linux" ]]; then
    JAVA_HOME_DIR="${JAVA_HOME:-}"
    if [[ -n "$JAVA_HOME_DIR" && -d "$JAVA_HOME_DIR/include" ]]; then
      echo "==> Building host Linux keyfold-ffi and JNI library..."
      (cd "$CORE_DIR" && cargo build "${CARGO_FLAGS[@]}" -p keyfold-ffi)
      mkdir -p "$HOST_JNI_OUT"
      cc -shared -fPIC -O2 \
        -I"$JAVA_HOME_DIR/include" \
        -I"$JAVA_HOME_DIR/include/linux" \
        -I"$ANDROID_NATIVE_DIR/include" \
        "$JNI_C" \
        "$CORE_DIR/target/release/libkeyfold_ffi.a" \
        -lpthread -ldl -lm \
        -o "$HOST_JNI_OUT/libkeyfold_jni.so"
    fi
  fi
fi

echo "==> Done:"
ls -lh "$ANDROID_NATIVE_DIR/arm64-v8a/libkeyfold_ffi.a" "$ANDROID_NATIVE_DIR/x86_64/libkeyfold_ffi.a"
