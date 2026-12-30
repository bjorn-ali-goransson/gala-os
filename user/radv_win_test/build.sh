#!/bin/sh
# Builds user/bin/radv_win_test.exe: user/lx/radv_test/main.c, the Linux
# program, compiled for Windows with mingw-w64 (this directory's dlfcn.h
# loads vulkan-1.dll), so the Windows ICD's transcript is compared with
# Linux's line for line (xtask scenario radv_win). Reproducible (no
# timestamp, no debug info). Needs x86_64-w64-mingw32-gcc and git (the
# Vulkan headers, Khronos' Vulkan-Headers at the tag and commit
# user/lx/build.sh pins for radv_test; Apache-2.0 OR MIT,
# THIRD_PARTY.md); without them keep the checked-in binary.
set -eu
HEADERS_TAG=v1.4.341
HEADERS_COMMIT=b5c8f996196ba4aa6d8f97e52b5d3b6e70f7e4e2
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DIR="$ROOT/user/radv_win_test"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
git clone -q --depth 1 --branch "$HEADERS_TAG" https://github.com/KhronosGroup/Vulkan-Headers "$TMP/headers" 2>/dev/null
test "$(git -C "$TMP/headers" rev-parse HEAD)" = "$HEADERS_COMMIT"
x86_64-w64-mingw32-gcc -O1 -g0 -s -Wl,--no-insert-timestamp -I "$DIR" -I "$TMP/headers/include" \
    -o "$ROOT/user/bin/radv_win_test.exe" "$ROOT/user/lx/radv_test/main.c"
sha256sum "$ROOT/user/bin/radv_win_test.exe"
