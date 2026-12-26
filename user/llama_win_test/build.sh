#!/bin/sh
# Builds user/bin/llama_win_test.exe: user/lx/llama_test/main.c, the Linux
# program, compiled for Windows with mingw-w64 (this directory's dlfcn.h
# loads libllama.dll and maps ggml's backend file names), so llama.cpp's
# Windows build generates its tokens beside Linux's line for line (xtask
# scenario llama_win_vulkan). Reproducible (no timestamp, no debug info).
# Needs x86_64-w64-mingw32-gcc and llama.cpp's headers, from the source
# release `cargo xtask llama` builds (PREBUILT "llama-source", which
# `cargo xtask binaries --build` fetches into target/prebuilt; MIT,
# THIRD_PARTY.md); without them keep the checked-in binary.
# clock_gettime is winpthreads' (mingw-w64 13's time.h makes it
# clock_gettime64), linked statically: the program imports only system
# DLLs. -D__USE_MINGW_ANSI_STDIO=1: mingw-w64's own printf, which knows
# C99's %zu (llama_test's device numbers), not the msvcrt one.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DIR="$ROOT/user/llama_win_test"
SOURCE="$ROOT/target/prebuilt/llama-source/b8681.tar.gz"
[ -f "$SOURCE" ] || { echo "$0: no $SOURCE (cargo xtask binaries --build fetches it)" >&2; exit 1; }
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
tar -xzf "$SOURCE" -C "$TMP" llama.cpp-b8681/include llama.cpp-b8681/ggml/include
SRC="$TMP/llama.cpp-b8681"
x86_64-w64-mingw32-gcc -O1 -g0 -s -Wl,--no-insert-timestamp -D__USE_MINGW_ANSI_STDIO=1 \
    -I "$DIR" -I "$SRC/include" -I "$SRC/ggml/include" \
    -o "$ROOT/user/bin/llama_win_test.exe" "$ROOT/user/lx/llama_test/main.c" -l:libwinpthread.a
sha256sum "$ROOT/user/bin/llama_win_test.exe"
