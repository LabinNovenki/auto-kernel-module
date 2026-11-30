#!/bin/sh
set -eu

output=$1
shift
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
sdk=${ANDROID_SDK_ROOT:-${ANDROID_HOME:-"$HOME/Library/Android/sdk"}}
ndk=${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}
compiler=

find_compiler() {
    for candidate in "$1"/toolchains/llvm/prebuilt/darwin-*/bin/clang++; do
        if [ -x "$candidate" ]; then
            compiler=$candidate
            return 0
        fi
    done
    return 1
}

if [ -n "$ndk" ]; then
    find_compiler "$ndk" || true
else
    candidates=$(find "$sdk/ndk" -mindepth 1 -maxdepth 1 -type d -print 2>/dev/null |
        awk -F/ '{print $NF}' | sort -t. -k1,1nr -k2,2nr -k3,3nr)
    for version in $candidates; do
        if find_compiler "$sdk/ndk/$version"; then break; fi
    done
fi

if [ -z "$compiler" ]; then
    echo "Android NDK compiler was not found. Install the NDK or set ANDROID_NDK_HOME." >&2
    exit 1
fi

mkdir -p "$(dirname -- "$output")"
temporary=$(mktemp "${output}.XXXXXX")
trap 'rm -f "$temporary"' EXIT
"$compiler" --target=aarch64-linux-android29 -std=c++20 -O2 -g -fPIE -pie \
    -ffunction-sections -fdata-sections -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
    -static-libstdc++ -pthread -Wall -Wextra -Werror -Wl,--gc-sections -Wl,--build-id=sha1 \
    "$@" "$root/host/native/bridge/bridge_main.cpp" -o "$temporary"
chmod 755 "$temporary"
mv -f "$temporary" "$output"
