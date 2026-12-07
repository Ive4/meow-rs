#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 3 || ! $3 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    printf 'Usage: %s <OpenHarmony native SDK> <Core artifact directory> <peer IPv4>\n' "$0" >&2
    exit 2
fi

sdk=$1
artifacts=$2
peer=$3
fixture=$(cd -- "$(dirname -- "$0")" && pwd)
libs="$fixture/entry/libs/x86_64"
mkdir -p -- "$libs"
cp -- "$artifacts/libflclash_rust-x86_64-unknown-linux-ohos.so" "$libs/libflclash_rust.so"
cp -- "$artifacts/libc++_shared-x86_64-unknown-linux-ohos.so" "$libs/libc++_shared.so"

"$sdk/llvm/bin/clang++" --target=x86_64-linux-ohos --sysroot="$sdk/sysroot" \
    -std=c++20 -Wall -Wextra -Werror -Wno-deprecated-declarations -fPIC -shared \
    -DMEOW_TEST_PEER="\"$peer\"" "$fixture/native/test_bridge.cpp" \
    -L"$libs" -lflclash_rust -lace_napi.z -o "$libs/libmeowtunfixture.so"
