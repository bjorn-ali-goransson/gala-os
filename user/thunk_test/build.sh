#!/bin/sh
# Builds user/bin/thunk_test.exe (x64) with mingw-w64. Reproducible (no
# timestamp, no debug info). Needs x86_64-w64-mingw32-gcc; without it keep
# the checked-in binary.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT/user/thunk_test"
x86_64-w64-mingw32-gcc -Os -g0 -s -Wall -Wextra -Wl,--no-insert-timestamp -o "$ROOT/user/bin/thunk_test.exe" main.c
sha256sum "$ROOT/user/bin/thunk_test.exe"
