#!/bin/sh
# Builds user/bin/sxs_test.exe (x64) and wow64_sxs_test.exe (x86, the same
# sources through WOW64) with mingw-w64: the libraries (dll.c), the program
# with a manifest (child.c) and the one that carries them (main.c).
# Reproducible (no timestamp, no debug info). Needs
# x86_64-w64-mingw32-gcc, i686-w64-mingw32-gcc and their windres; without
# them keep the checked-in binaries.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$ROOT/user/sxs_test"

# build <mingw's prefix> <DllMain's symbol> <the test's name>
build() {
    out="$WORK/$3"
    mkdir "$out"
    flags="-Os -g0 -s -Wall -Wextra -Wl,--no-insert-timestamp -DNAME=\"$3\""
    library="$flags -shared -nostdlib -Wl,-e,$2"
    source="$ROOT/user/sxs_test/dll.c"
    # Each library is linked under the name its importers know it by, and
    # without the folder: ld makes a DLL's base address of the name it is
    # given, and the folder's is another each time.
    (cd "$out" && $1-gcc $library -o b.dll "$source" -lkernel32)
    (cd "$out" && $1-gcc $library -o e.dll "$source" -lkernel32)
    (cd "$out" && $1-gcc $library -DNEXT -o a.dll "$source" b.dll -lkernel32)
    echo '2 24 "own.manifest"' | $1-windres -I . -o "$out/own.o"
    (cd "$out" && $1-gcc $library -DNEXT -o own.dll "$source" own.o e.dll -lkernel32)
    echo '1 24 "child.manifest"' | $1-windres -I . -o "$out/child.o"
    $1-gcc $flags -o "$out/child.exe" child.c "$out/child.o" "$out/a.dll"
    cat > "$out/files.rc" <<'RC'
1 RCDATA "child.exe"
2 RCDATA "a.dll"
3 RCDATA "b.dll"
4 RCDATA "e.dll"
5 RCDATA "own.dll"
RC
    (cd "$out" && $1-windres -o files.o files.rc)
    $1-gcc $flags -o "$ROOT/user/bin/$3.exe" main.c "$out/files.o"
}
build x86_64-w64-mingw32 DllMain sxs_test
build i686-w64-mingw32 _DllMain@12 wow64_sxs_test
sha256sum "$ROOT/user/bin/sxs_test.exe" "$ROOT/user/bin/wow64_sxs_test.exe"
