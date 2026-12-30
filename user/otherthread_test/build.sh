#!/bin/sh
# Builds user/bin/otherthread_test.exe (x64) and wow64_otherthread_test.exe (x86,
# the same source through WOW64) with mingw-w64. Reproducible (no
# timestamp, no debug info). Needs x86_64-w64-mingw32-gcc and
# i686-w64-mingw32-gcc; without them keep the checked-in binaries.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT/user/otherthread_test"
for arch in x86_64: i686:wow64_; do
    name="${arch#*:}otherthread_test"
    "${arch%%:*}-w64-mingw32-gcc" -Os -g0 -s -Wall -Wextra -Wl,--no-insert-timestamp \
        -DNAME="\"$name\"" -o "$ROOT/user/bin/$name.exe" main.c -ladvapi32
    sha256sum "$ROOT/user/bin/$name.exe"
done
