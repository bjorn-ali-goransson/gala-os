#!/bin/sh
# Builds target/micro/busybox: BusyBox 1.36.1 for x86-64 Linux with only
# what gala micro's demonstration runs (vi, sh, ls, cat, echo, uname),
# static against musl: 170 KB, for a flash of 4 MB.
#
# BusyBox is GPL-2.0, so the binary is not in the repository. Its source
# is the release's tarball, unchanged, as Ubuntu's archive keeps it
# (busybox_1.36.1.orig.tar.bz2), and this script; whoever hands a board
# with it on to somebody else owes them both.
#
# Needs gcc, make, linux-libc-dev and musl-tools (or MUSL_GCC=<a compiler
# for musl that finds the Linux headers>).
# Usage: micro/busybox.sh [out]; the source goes to <out>.tar.bz2, for
# micro/package.sh.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/../target/micro/busybox}
url=http://archive.ubuntu.com/ubuntu/pool/main/b/busybox/busybox_1.36.1.orig.tar.bz2
sha256=b8cc24c9574d809e7279c3be349795c5d5ceb6fdf19ca709f80cde50e47de314
mkdir -p "$(dirname "$out")"
out=$(cd "$(dirname "$out")" && pwd)/$(basename "$out")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -sSfL -o "$tmp/source.tar.bz2" "$url"
echo "$sha256  $tmp/source.tar.bz2" | sha256sum -c - >/dev/null
tar xjf "$tmp/source.tar.bz2" -C "$tmp"
cc=${MUSL_GCC:-}
if [ -z "$cc" ]; then
	# musl-gcc sees musl's headers alone; BusyBox also wants Linux's.
	mkdir "$tmp/include"
	cp -r /usr/include/linux /usr/include/asm-generic "$tmp/include"
	cp -r /usr/include/x86_64-linux-gnu/asm "$tmp/include/asm"
	printf '#!/bin/sh\nexec musl-gcc "$@" -idirafter %s\n' "$tmp/include" >"$tmp/cc"
	chmod +x "$tmp/cc"
	cc=$tmp/cc
fi
export SOURCE_DATE_EPOCH=1700000000 KBUILD_BUILD_TIMESTAMP='@1700000000'
cd "$tmp/busybox-1.36.1"
make -s allnoconfig >/dev/null
options="STATIC LFS BUSYBOX SHOW_USAGE ECHO CAT LS UNAME VI
	FEATURE_LS_FILETYPES FEATURE_LS_SORTFILES FEATURE_VI_COLON
	FEATURE_VI_COLON_EXPAND FEATURE_VI_YANKMARK FEATURE_VI_SEARCH
	FEATURE_VI_DOT_CMD FEATURE_VI_READONLY FEATURE_VI_SETOPTS
	FEATURE_VI_SET FEATURE_VI_WIN_RESIZE FEATURE_VI_UNDO"
# An option appears once what it depends on is set: three times suffice.
for pass in 1 2 3; do
	for name in $options; do
		sed -i "s/^# CONFIG_$name is not set\$/CONFIG_$name=y/" .config
	done
	yes '' | make -s oldconfig >/dev/null
done
for name in $options; do
	grep -qx "CONFIG_$name=y" .config || { echo "no option $name" >&2; exit 1; }
done
make -s -j2 CC="$cc" HOSTCC=gcc EXTRA_CFLAGS=-g0 EXTRA_LDFLAGS=-Wl,--build-id=none busybox >"$tmp/log" 2>&1 ||
	{ cat "$tmp/log" >&2; exit 1; }
# gala micro's interpreter has no AVX. Ubuntu's amd64v3 builds of gcc and of
# musl's libc emit it (user/lx/build.sh has the whole story).
vex=$(objdump -d busybox | grep -cE '%[xy]mm[0-9]+,%[xy]mm[0-9]+,%[xy]mm|[[:space:]](andn|bzhi|mulx|rorx|sarx|shlx|shrx|vmov[a-z0-9]*|vp[a-z]+|vzeroupper)[[:space:]]' || true)
if [ "$vex" != 0 ]; then
	echo "micro/busybox.sh: BusyBox came out with $vex AVX or BMI instructions: the" >&2
	echo "  compiler or musl is Ubuntu's amd64v3 build. Install the plain amd64 one" >&2
	echo "  (clear APT::Architecture-Variants), as CI's job micro does." >&2
	exit 1
fi
cp busybox "$out"
cp "$tmp/source.tar.bz2" "$out.tar.bz2"
ls -l "$out"
