#!/bin/sh
# Builds user/bin/dcomp_test.exe and dcomp_screen_test.exe (the same
# source with a window to look at) with mingw-w64: reproducible (no
# timestamp, no debug info). Needs x86_64-w64-mingw32-gcc and -windres;
# without them keep the checked-in binaries. The manifest says the
# program knows Windows 8, without which Windows makes no layered child
# windows.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT/user/dcomp_test"
RES=$(mktemp)
trap 'rm -f "$RES"' EXIT
x86_64-w64-mingw32-windres -O coff dcomp_test.rc "$RES"
for name in dcomp_test dcomp_screen_test; do
    show=""
    [ "$name" = dcomp_test ] || show="-DSCREEN"
    x86_64-w64-mingw32-gcc -Os -g0 -s -Wall -Wextra -Wl,--no-insert-timestamp $show \
        -DNAME="\"$name\"" -o "$ROOT/user/bin/$name.exe" main.c "$RES" -luser32 -lgdi32 -ld3d11 -ldxgi
    sha256sum "$ROOT/user/bin/$name.exe"
done
