#!/usr/bin/env bash
set -euo pipefail

target=$1
output=$2
bridge=$(cd "$(dirname "$0")" && pwd)
target_dir=${CARGO_TARGET_DIR:-"$bridge/target"}
suffix=${target//-/_}
toolchain="$target_dir/toolchains/$target.cmake"
mkdir -p "$(dirname "$toolchain")" "$output"

case "$target" in
  armv7-linux-androideabi|aarch64-linux-android|x86_64-linux-android)
    sdk=${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to Android NDK r28c}
    llvm="$sdk/toolchains/llvm/prebuilt/linux-x86_64"
    case "$target" in
      armv7-*) abi=armeabi-v7a; clang_target=armv7a-linux-androideabi; runtime_target=arm-linux-androideabi ;;
      aarch64-*) abi=arm64-v8a; clang_target=$target; runtime_target=$target ;;
      x86_64-*) abi=x86_64; clang_target=$target; runtime_target=$target ;;
    esac
    linker="$llvm/bin/$clang_target"24-clang
    flags="--target=${clang_target}24 --sysroot=$llvm/sysroot"
    runtime="$llvm/sysroot/usr/lib/$runtime_target/libc++_shared.so"
    cat > "$toolchain" <<EOF
set(ANDROID_ABI "$abi")
set(ANDROID_PLATFORM android-24)
set(ANDROID_STL c++_shared)
include("$sdk/build/cmake/android.toolchain.cmake")
EOF
    symbols=()
    for method in backupCodec invokeMethod quickSetup setEventListener startTun stopTun startListener \
        stopListener forceGC updateDns resetNetwork getTraffic getTotalTraffic; do
      symbols+=("Java_com_follow_clash_core_rust_Mobile_$method")
    done
    ;;
  aarch64-unknown-linux-ohos|x86_64-unknown-linux-ohos)
    sdk=${OHOS_NDK_HOME:?Set OHOS_NDK_HOME to the OpenHarmony SDK native directory}
    llvm="$sdk/llvm"
    clang_target=${target/-unknown/}
    abi=x86_64
    if [[ "$target" == aarch64-* ]]; then abi=arm64-v8a; fi
    linker="$target_dir/toolchains/$target-linker"
    flags="--target=$clang_target --sysroot=$sdk/sysroot"
    runtime="$llvm/lib/$clang_target/libc++_shared.so"
    cat > "$linker" <<EOF
#!/usr/bin/env bash
exec "$llvm/bin/clang" --target="$clang_target" --sysroot="$sdk/sysroot" -L"$llvm/lib/$clang_target" "\$@"
EOF
    chmod +x "$linker"
    cat > "$toolchain" <<EOF
set(OHOS_ARCH "$abi")
set(OHOS_STL c++_shared)
include("$sdk/build/cmake/ohos.toolchain.cmake")
EOF
    export "BORING_BSSL_SYSROOT_$suffix=$sdk/sysroot"
    symbols=(FlClashRun FlClashRunH1 FlClashFree FlClashBackupCodec FlClashStartTun FlClashStartTunH1
             FlClashTunActiveH1 FlClashStopTun
             FlClashStopCore FlClashTrimMemory FlClashEnterLightweight FlClashTakeOwners FlClashResolveOwner)
    ;;
  *)
    echo "Unsupported FlClash mobile target: $target" >&2
    exit 1
    ;;
esac

export PATH="$llvm/bin:$PATH"
export "CARGO_TARGET_${suffix^^}_LINKER=$linker"
export "CC_$suffix=$llvm/bin/clang"
export "CXX_$suffix=$llvm/bin/clang++"
export "AR_$suffix=$llvm/bin/llvm-ar"
export "CFLAGS_$suffix=$flags"
export "CXXFLAGS_$suffix=$flags"
export "BINDGEN_EXTRA_CLANG_ARGS_$suffix=$flags"
export "CMAKE_TOOLCHAIN_FILE_$suffix=$toolchain"
export "BORING_BSSL_RUST_CPPLIB_$suffix=c++_shared"

cargo rustc --manifest-path "$bridge/Cargo.toml" --release --locked --lib \
  --target "$target" --target-dir "$target_dir" -- -C link-arg=-Wl,-soname,libflclash_rust.so
library="$target_dir/$target/release/libflclash.so"
exports=$("$llvm/bin/llvm-nm" -D --defined-only --format=posix "$library" | cut -d ' ' -f 1)
for symbol in "${symbols[@]}"; do
  grep -Fxq "$symbol" <<< "$exports" || { echo "Missing $target export: $symbol" >&2; exit 1; }
done
cp "$library" "$output/libflclash_rust-$target.so"
cp "$runtime" "$output/libc++_shared-$target.so"
