#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CORE_DIR="$ROOT_DIR/core"
ANDROID_NATIVE_DIR="$ROOT_DIR/apps/android/app/src/main/cpp/prebuilt"
HOST_JNI_OUT="$ROOT_DIR/apps/android/app/build/host-jni"
HEADERS_SRC="$CORE_DIR/ffi/include/keyfold_ffi.h"

NDK_HOME="${ANDROID_NDK_HOME:-$HOME/Library/Android/sdk/ndk/28.1.13356709}"
if [[ ! -d "$NDK_HOME" ]]; then
  NDK_HOME="$(find "$HOME/Library/Android/sdk/ndk" -maxdepth 1 -mindepth 1 -type d 2>/dev/null | sort | tail -n 1 || true)"
fi
if [[ -z "$NDK_HOME" || ! -d "$NDK_HOME" ]]; then
  echo "ERROR: Android NDK not found. Set ANDROID_NDK_HOME." >&2
  exit 1
fi

TOOLCHAIN="$NDK_HOME/toolchains/llvm/prebuilt/darwin-x86_64"
if [[ ! -d "$TOOLCHAIN" ]]; then
  TOOLCHAIN="$NDK_HOME/toolchains/llvm/prebuilt/darwin-arm64"
fi

echo "==> Using NDK toolchain: $TOOLCHAIN"

export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/bin/aarch64-linux-android26-clang"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$TOOLCHAIN/bin/x86_64-linux-android26-clang"
export CC_aarch64_linux_android="$TOOLCHAIN/bin/aarch64-linux-android26-clang"
export CC_x86_64_linux_android="$TOOLCHAIN/bin/x86_64-linux-android26-clang"
export AR_aarch64_linux_android="$TOOLCHAIN/bin/llvm-ar"
export AR_x86_64_linux_android="$TOOLCHAIN/bin/llvm-ar"

echo "==> Building keyfold-ffi static libraries for Android (arm64-v8a, x86_64) and host JVM..."
(
  cd "$CORE_DIR"
  cargo build --release --offline -p keyfold-ffi --target aarch64-linux-android
  cargo build --release --offline -p keyfold-ffi --target x86_64-linux-android
  cargo build --release --offline -p keyfold-ffi --target aarch64-apple-darwin
)

mkdir -p "$ANDROID_NATIVE_DIR/arm64-v8a" "$ANDROID_NATIVE_DIR/x86_64" "$ANDROID_NATIVE_DIR/include"
cp "$HEADERS_SRC" "$ANDROID_NATIVE_DIR/include/keyfold_ffi.h"
cp "$CORE_DIR/target/aarch64-linux-android/release/libkeyfold_ffi.a" "$ANDROID_NATIVE_DIR/arm64-v8a/libkeyfold_ffi.a"
cp "$CORE_DIR/target/x86_64-linux-android/release/libkeyfold_ffi.a" "$ANDROID_NATIVE_DIR/x86_64/libkeyfold_ffi.a"

# Build host macOS JNI shared library if keyfold_jni.c exists, so `./gradlew testDebugUnitTest`
# runs against the REAL compiled Rust core on the JVM!
JNI_C="$ROOT_DIR/apps/android/app/src/main/cpp/keyfold_jni.c"
if [[ -f "$JNI_C" ]]; then
  JAVA_HOME_DIR="${JAVA_HOME:-$(/usr/libexec/java_home 2>/dev/null || true)}"
  if [[ -n "$JAVA_HOME_DIR" && -d "$JAVA_HOME_DIR/include" ]]; then
    mkdir -p "$HOST_JNI_OUT"
    echo "==> Building host JNI library for JVM unit tests ($HOST_JNI_OUT/libkeyfold_jni.dylib)..."
    clang -shared -fPIC -O2 \
      -I"$JAVA_HOME_DIR/include" \
      -I"$JAVA_HOME_DIR/include/darwin" \
      -I"$ANDROID_NATIVE_DIR/include" \
      "$JNI_C" \
      "$CORE_DIR/target/aarch64-apple-darwin/release/libkeyfold_ffi.a" \
      -framework Security -framework CoreFoundation \
      -o "$HOST_JNI_OUT/libkeyfold_jni.dylib"
  fi
fi

echo "==> Done:"
ls -lh "$ANDROID_NATIVE_DIR/arm64-v8a/libkeyfold_ffi.a" "$ANDROID_NATIVE_DIR/x86_64/libkeyfold_ffi.a"
