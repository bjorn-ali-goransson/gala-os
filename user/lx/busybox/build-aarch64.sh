#!/bin/sh
# Builds user/lx/bin/aarch64/busybox: busybox 1.35.0 for aarch64 Linux,
# static (ET_EXEC), against musl -- the aarch64 counterpart of the x86-64
# busybox the Linux personality runs (xtask's PREBUILT `busybox-linux`,
# busybox.net's 1.35.0 x86_64-linux-musl build), which busybox.net does
# not publish for aarch64. The aarch64 images ship it as /bin/busybox of
# their WSL distribution and as `lx/busybox` (ARCHITECTURE "The WSL
# distribution"; THIRD_PARTY "BusyBox for Linux (aarch64)").
#
# The same release as busybox.net's build, and its configuration as far
# as it can be seen (busybox.net does not publish its .config):
# `make defconfig`, which behaves as busybox.net's does (an interactive
# ash prints no banner, ls colours by default, no standalone shell),
# static, with the applets of busybox.net's `busybox --list` -- the 12
# it has that defconfig does not, without the 9 defconfig has that it
# does not -- but one: no `tc`, whose 1.35.0 source does not compile
# against the Linux 7.0 headers (they no longer define the CBQ queueing
# discipline it reads).
#
# The toolchain: clang (--target=aarch64-linux-musl) and ld.lld, against
# musl 1.2.5 built here (../aarch64-musl.sh, shared with
# ../build-aarch64.sh), the Linux UAPI headers of Ubuntu 26.04's arm64
# linux-libc-dev and the aarch64 libgcc.a of its libgcc-15-dev (musl
# leaves the 128-bit long double arithmetic its printf uses to the
# compiler's runtime library), both .debs from ports.ubuntu.com's pool
# checked against the SHA-256 of the release's signed Packages index.
# Every input is pinned by its SHA-256 and fetched once into
# target/lx-aarch64-busybox; the build tree is a temporary directory,
# removed at the end. Reproducible (a fixed build date, user and host,
# no build id, stripped), but the bytes depend on clang's version: built
# with Ubuntu clang 18.1.3 and LLD 18.1.3. CI does not rebuild it, so a
# change here means running this script and committing what it builds.
#
# busybox is GPL-2.0: the corresponding source is the release tarball
# below (busybox.net keeps every release) and this script.
#
# Usage: user/lx/busybox/build-aarch64.sh [out]
#        (default user/lx/bin/aarch64/busybox)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
out=${1:-$root/user/lx/bin/aarch64/busybox}
BUSYBOX=busybox-1.35.0
BUSYBOX_SHA256=faeeb244c35a348a334f4a59e44626ee870fb07b6884d68c10ae8bc19f83a694
# busybox.net's applets that defconfig leaves out, and defconfig's that
# busybox.net's build leaves out (its `busybox --list` against this
# one's), and tc (above).
APPLETS_ON="AR FLASH_ERASEALL FLASH_LOCK FLASH_UNLOCK FLASHCP INOTIFYD LZOPCAT MKFS_REISER NUKE TUNE2FS UNCOMPRESS UNLZOP"
APPLETS_OFF="BEEP ETHER_WAKE I2CDETECT IFUP IFDOWN LOGREAD NANDDUMP NANDWRITE READAHEAD TC"
. "$root/user/lx/aarch64-musl.sh"
cache=$root/target/lx-aarch64-busybox
mkdir -p "$cache"
fetch() { # url sha256
	file=$cache/$(basename "$1")
	[ -f "$file" ] || curl -sSfL -o "$file" "$1"
	echo "$2  $file" | sha256sum -c - >/dev/null
}
fetch "https://busybox.net/downloads/$BUSYBOX.tar.bz2" "$BUSYBOX_SHA256"
ports=https://ports.ubuntu.com/ubuntu-ports/pool/main
fetch "$ports/l/linux/linux-libc-dev_7.0.0-14.14_arm64.deb" \
	e86f6bbf7bebdc1958241b546ca9467c35fc29f57c01d4f0336c1908ca21f2fe
fetch "$ports/g/gcc-15/libgcc-15-dev_15.2.0-16ubuntu1_arm64.deb" \
	d088c97ff459ab243eb369666dfc43b92f278556e45d72c2def4d7657d728fe4

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# The headers: musl's, then the kernel's UAPI (asm/ is the arm64 one).
dpkg-deb -x "$cache/linux-libc-dev_7.0.0-14.14_arm64.deb" "$tmp/linux"
dpkg-deb -x "$cache/libgcc-15-dev_15.2.0-16ubuntu1_arm64.deb" "$tmp/libgcc"
inc=$tmp/include
cp -r "$musl/include" "$inc"
for d in "$tmp/linux/usr/include"/*; do
	[ "$(basename "$d")" = aarch64-linux-gnu ] || cp -r "$d" "$inc/"
done
cp -r "$tmp/linux/usr/include/aarch64-linux-gnu/asm" "$inc/asm"
libgcc=$tmp/libgcc/usr/lib/gcc/aarch64-linux-gnu/15/libgcc.a
# The compiler busybox's make runs: compiling, clang against those
# headers only; its partial links (`-r`, the built-in.o files), ld.lld
# as they are; the program's link, ld.lld with musl's start files, libc
# and libgcc (no crtbegin/crtend: musl needs neither).
cat >"$tmp/cc" <<-EOF
	#!/bin/sh
	for a in "\$@"; do
		case \$a in -c | -E | -S | -M | -MM) exec clang --target=aarch64-linux-musl -nostdinc -isystem "$inc" "\$@" ;; esac
		case \$a in -r) exec clang --target=aarch64-linux-musl -fuse-ld=lld "\$@" ;; esac
	done
	exec clang --target=aarch64-linux-musl -fuse-ld=lld -static -nostdlib -L"$musl/lib" \\
		"$musl/lib/crt1.o" "$musl/lib/crti.o" "\$@" "$musl/lib/libc.a" "$libgcc" "$musl/lib/crtn.o"
EOF
chmod +x "$tmp/cc"

export SOURCE_DATE_EPOCH=1700000000
export KBUILD_BUILD_TIMESTAMP='@1700000000'
export KBUILD_BUILD_USER=gala KBUILD_BUILD_HOST=gala
tar xjf "$cache/$BUSYBOX.tar.bz2" -C "$tmp"
cd "$tmp/$BUSYBOX"
make -s defconfig >/dev/null
on() { sed -i "s/^# CONFIG_$1 is not set\$/CONFIG_$1=y/" .config; grep -qx "CONFIG_$1=y" .config; }
off() { sed -i "s/^CONFIG_$1=y\$/# CONFIG_$1 is not set/" .config; grep -qx "# CONFIG_$1 is not set" .config; }
on STATIC
for a in $APPLETS_ON; do on "$a"; done
for a in $APPLETS_OFF; do off "$a"; done
yes '' | make -s oldconfig >/dev/null
make -s -j"$(nproc)" CC="$tmp/cc" HOSTCC=gcc AR=llvm-ar NM=llvm-nm STRIP=llvm-strip \
	OBJCOPY=llvm-objcopy EXTRA_CFLAGS='-g0' EXTRA_LDFLAGS='-Wl,--build-id=none' busybox >/dev/null
mkdir -p "$(dirname "$out")"
llvm-strip -o "$out" busybox_unstripped
chmod 755 "$out"
sha256sum "$out"
