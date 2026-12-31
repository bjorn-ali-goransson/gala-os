#!/bin/sh
# Builds gala micro's kernel32.dll and the program that tests it, and puts
# them where micro's tests and the board take them from.
set -eu
cd "$(dirname "$0")/../.."
target=x86_64-pc-windows-msvc
cargo build --release --target $target -p micro_kernel32 -p micro_crt_test "$@"
cp target/$target/release/micro_kernel32.dll micro/dlls/kernel32.dll
cp target/$target/release/micro_crt_test.exe micro/dlls/micro_crt_test.exe
