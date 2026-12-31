#!/bin/sh
# Builds gala micro's kernel32.dll and the program that tests it, and puts
# them where micro's tests and the board take them from.
set -eu
cd "$(dirname "$0")/../.."
target=x86_64-pc-windows-msvc
out=${CARGO_TARGET_DIR:-target}/$target/release
cargo build --release --target $target -p micro_kernel32 -p micro_crt_test "$@"
cp "$out"/micro_kernel32.dll micro/dlls/kernel32.dll
cp "$out"/micro_crt_test.exe micro/dlls/micro_crt_test.exe
# The same DLL with windows, for an image with graphics.
cargo build --release --target $target -p micro_kernel32 -p micro_gui_test --features micro_kernel32/graphics "$@"
cp "$out"/micro_kernel32.dll micro/dlls/windows.dll
cp "$out"/micro_gui_test.exe micro/dlls/micro_gui_test.exe
