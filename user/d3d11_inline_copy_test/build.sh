#!/bin/sh
# Builds user/bin/d3d11_inline_copy_test.exe from main.c with mingw-w64:
# reproducible (no timestamp, no debug info). Needs
# x86_64-w64-mingw32-gcc; without it keep the checked-in binary. The
# Direct3D 11 and DXGI headers are mingw-w64's own, so nothing is
# fetched. shaders.h is fxc's output for shaders.hlsl, from the pinned
# Windows SDK; it is checked in because fxc runs only on Windows.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
x86_64-w64-mingw32-gcc -O1 -g0 -s -Wall -Wextra -Wl,--no-insert-timestamp \
    -o "$ROOT/user/bin/d3d11_inline_copy_test.exe" \
    -I"$ROOT/user/d3d11_inline_copy_test" \
    "$ROOT/user/d3d11_inline_copy_test/main.c" \
    -luser32 -ldxguid
sha256sum "$ROOT/user/bin/d3d11_inline_copy_test.exe"
