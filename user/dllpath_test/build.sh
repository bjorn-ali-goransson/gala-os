#!/bin/sh
# Builds user/bin/dllpath_test.exe (x64) and wow64_dllpath_test.exe
# (x86, the same sources through WOW64) with mingw-w64: the library (dll.c),
# the child that imports it (child.c) and the program that carries them
# (main.c). Reproducible (no timestamp, no debug info). Needs
# x86_64-w64-mingw32-gcc, i686-w64-mingw32-gcc and their
# windres; without them keep the checked-in binaries.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$ROOT/user/dllpath_test"

# build <mingw's prefix> <DllMain's symbol> <the child's> <the test's name>
build() {
    out="$WORK/$4"
    mkdir "$out"
    flags="-Os -g0 -s -Wall -Wextra -Wl,--no-insert-timestamp"
    # Named without the folder: ld makes a DLL's base address of the name it
    # is given, and the folder's is another each time.
    (cd "$out" && $1-gcc $flags -shared -nostdlib -Wl,-e,$2 -o lib.dll "$ROOT/user/dllpath_test/dll.c" -lkernel32)
    $1-gcc $flags -nostdlib -mwindows -Wl,-e,$3 -o "$out/child.exe" child.c "$out/lib.dll" -lkernel32
    printf '1 RCDATA "lib.dll"\n2 RCDATA "child.exe"\n' > "$out/files.rc"
    (cd "$out" && $1-windres -o files.o files.rc)
    $1-gcc $flags -DNAME="\"$4\"" -DLNAME="L\"$4\"" -o "$ROOT/user/bin/$4.exe" main.c "$out/files.o"
}
build x86_64-w64-mingw32 DllMain start dllpath_test
build i686-w64-mingw32 _DllMain@12 _start wow64_dllpath_test
sha256sum "$ROOT/user/bin/dllpath_test.exe" "$ROOT/user/bin/wow64_dllpath_test.exe"
