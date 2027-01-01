#!/bin/sh
# Builds user/bin/browser_setup_test.exe from main.c with mingw-w64:
# reproducible (no timestamp, no debug info), with the resources its
# listing checks count. Needs x86_64-w64-mingw32-gcc and -windres; without
# them keep the checked-in binary.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
printf 'one' > "$WORK/one.bin"
printf 'two!' > "$WORK/two.bin"
cat > "$WORK/test.rc" <<'RC'
ONE B7 "one.bin"
TWO B7 "two.bin"
7 B7 "two.bin"
alpha B7 "two.bin"
SETUP BL "one.bin"
5 RCDATA "one.bin"
3 RCDATA "two.bin"
RC
(cd "$WORK" && x86_64-w64-mingw32-windres --preprocessor=cat -i test.rc -O coff -o test.o)
x86_64-w64-mingw32-gcc -O1 -g0 -s -Wall -Wl,--no-insert-timestamp \
    -o "$ROOT/user/bin/browser_setup_test.exe" "$ROOT/user/browser_setup_test/main.c" "$WORK/test.o" \
    -lole32 -luuid -ladvapi32
sha256sum "$ROOT/user/bin/browser_setup_test.exe"
