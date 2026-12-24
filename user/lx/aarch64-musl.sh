# Sourced (not run) by user/lx/build-aarch64.sh and
# user/lx/busybox/build-aarch64.sh, with $root the repository: sets
# $musl to musl 1.2.5 built for aarch64 with clang (--target=
# aarch64-linux-musl, llvm-ar), static only, from its release tarball
# checked against MUSL_SHA256; unpacked and built once into
# target/lx-aarch64-musl, whose install/ is $musl (include/, lib/ with
# crt1.o, crti.o, crtn.o and libc.a).
MUSL=musl-1.2.5
MUSL_SHA256=a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4
musl_cache=$root/target/lx-aarch64-musl
musl=$musl_cache/install
if [ ! -f "$musl/lib/libc.a" ]; then
	mkdir -p "$musl_cache"
	tarball=$musl_cache/$MUSL.tar.gz
	[ -f "$tarball" ] || curl -sSfL -o "$tarball" "https://musl.libc.org/releases/$MUSL.tar.gz"
	echo "$MUSL_SHA256  $tarball" | sha256sum -c - >/dev/null
	rm -rf "$musl_cache/src" "$musl_cache/build"
	mkdir -p "$musl_cache/src" "$musl_cache/build"
	tar xzf "$tarball" -C "$musl_cache/src"
	(cd "$musl_cache/build" && "$musl_cache/src/$MUSL/configure" --target=aarch64-linux-musl \
		--prefix="$musl" --disable-shared CC="clang --target=aarch64-linux-musl" \
		AR=llvm-ar RANLIB=llvm-ranlib CFLAGS=-O2 >/dev/null &&
		make -j"$(nproc)" >/dev/null && make install >/dev/null)
	rm -rf "$musl_cache/src" "$musl_cache/build"
fi
