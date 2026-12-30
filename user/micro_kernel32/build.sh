#!/bin/sh
# Builds gala micro's kernel32.dll and puts it where micro's tests and the
# board take it from.
set -eu
cd "$(dirname "$0")/../.."
cargo build --release --locked --target x86_64-pc-windows-msvc -p micro_kernel32
cp target/x86_64-pc-windows-msvc/release/micro_kernel32.dll micro/dlls/kernel32.dll
