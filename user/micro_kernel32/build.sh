#!/bin/sh
# Builds gala micro's kernel32.dll and the program that tests it, and puts
# them where micro's tests and the board take them from.
set -eu
cd "$(dirname "$0")/../.."
target=x86_64-pc-windows-msvc
out=${CARGO_TARGET_DIR:-target}/$target/release
# The cargo home and the toolchain are elsewhere on every machine, and panic
# locations name them: mapped away as xtask's `user_build` does, so that the
# files are the same wherever they are built (CI compares them).
rust_src=$(rustc --print sysroot)/lib/rustlib/src/rust
commit=$(rustc -vV | sed -n 's/^commit-hash: //p')
flags="target.$target.rustflags=[\"--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo\", \"--remap-path-prefix=$rust_src=/rustc/$commit\"]"
cargo build --config "$flags" --release --target $target -p micro_kernel32 -p micro_crt_test "$@"
cp "$out"/micro_kernel32.dll micro/dlls/kernel32.dll
cp "$out"/micro_crt_test.exe micro/dlls/micro_crt_test.exe
# The same DLL with windows, for an image with graphics.
cargo build --config "$flags" --release --target $target -p micro_kernel32 -p micro_gui_test --features micro_kernel32/graphics "$@"
cp "$out"/micro_kernel32.dll micro/dlls/windows.dll
cp "$out"/micro_gui_test.exe micro/dlls/micro_gui_test.exe
# A path of this machine's that is in there all the same would only show as
# a difference on another.
for file in kernel32.dll micro_crt_test.exe windows.dll micro_gui_test.exe; do
	if grep -aqF -e "$HOME/" -e "$(dirname "$rust_src")" "micro/dlls/$file"; then
		echo "user/micro_kernel32/build.sh: $file names a directory of this machine:" >&2
		strings -n 6 "micro/dlls/$file" | grep -F "$HOME/" >&2
		exit 1
	fi
done
