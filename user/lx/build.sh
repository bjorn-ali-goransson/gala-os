#!/bin/sh
# Builds gala's Linux test programs (user/lx/<name>_test/main.c) with musl
# into user/lx/bin: each as a static executable (<name>_test, ET_EXEC) and
# as a static-pie (<name>_test-pie, ET_DYN without an interpreter).
# The tests in GLIBC_TESTS are built instead with the host's gcc against
# glibc, dynamically: <name>_test (ET_EXEC with an interpreter) and
# <name>_test-pie (a PIE), each of their lib*.c a shared library
# lib*.so beside them (found through DT_RUNPATH $ORIGIN).
#
# Needs musl-gcc (Ubuntu/Debian: apt install musl-tools; musl 1.2.5 and
# gcc 15 on Ubuntu 26.04, which CI uses) and, for GLIBC_TESTS, gcc with
# glibc's headers (gcc 15 and glibc 2.43 on Ubuntu 26.04), and for
# gtk_test GTK 3's libraries (apt install libgtk-3-0t64), and for
# radv_test git (Khronos' Vulkan-Headers, cloned at a pinned tag and
# commit into a temporary directory: Apache-2.0 OR MIT, THIRD_PARTY.md;
# VULKAN_HEADERS=<dir> names a checkout of that commit instead), and for
# llama_test curl and dpkg-deb (the headers of Ubuntu 26.04's libllama-dev
# and libggml-dev, fetched from Ubuntu's archive and checked against the
# SHA-256 of the release's signed Packages index below: MIT,
# THIRD_PARTY.md; LLAMA_HEADERS=<dir> names a directory that holds their
# usr/include instead). The build is reproducible
# (stripped, no build id, no file paths), so CI rebuilds and checks the
# result against the checked-in binaries (`cargo xtask lx-expect`) -- with
# the plain amd64 toolchain, which is what the check below is about.
#
# Usage: user/lx/build.sh [out_dir]   (default user/lx/bin)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/bin}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cc=${MUSL_GCC:-musl-gcc}
gcc=${GLIBC_GCC:-gcc}
# Linked against glibc, dynamically.
GLIBC_TESTS="dyn_test mapcarry_test tcpcarry_test ptycarry_test pidcarry_test unixcarry_test inotifycarry_test gtk_test radv_test llama_test"
# Linked against GTK 3 as well (the host's Ubuntu 26.04 libgtk-3-0t64, its
# libraries by soname: no development package needed; the program
# declares what it calls). The binary depends only on the sonames and
# the symbols' names, so any 3.24 build gives the same bytes.
GTK_LIBS="-l:libgtk-3.so.0 -l:libgdk-3.so.0 -l:libgobject-2.0.so.0 -l:libglib-2.0.so.0"
# radv_test compiles against the Vulkan headers and links nothing of
# Vulkan's (it dlopen()s the loader), so the headers are all it needs.
VULKAN_HEADERS_TAG=v1.4.341
VULKAN_HEADERS_COMMIT=b5c8f996196ba4aa6d8f97e52b5d3b6e70f7e4e2
# llama_test compiles against llama.cpp's and ggml's headers and links
# nothing of theirs (it dlopen()s libllama), so the headers are all it
# needs: those of the versions LINUX_ROOTS "llama" ships.
LLAMA_DEBS="
universe/l/llama.cpp/libllama-dev_8681+dfsg-1_amd64.deb 70895f29ba9a5f6f3b1bd209be97ab23cff12d54d1d905c11fbbd7e7f40ebf61
universe/g/ggml/libggml-dev_0.9.11-1_amd64.deb 68d92c54a94794b4867f992a182aa7f860b4a6196d3ef76c44b380b5b3973581
"
flags="-O2 -fno-stack-protector -fno-asynchronous-unwind-tables -fno-ident -Wall -Wextra -Werror -Wno-unused-function -Wl,--build-id=none -s"
cd "$here"
# Ubuntu 26.04 publishes two builds of each package under the same version:
# the plain amd64 one and an amd64v3 one optimised for x86-64-v3 (apt-cache
# policy names it "resolute/main amd64v3 Packages"; an image opts in with
# APT::Architecture-Variants, as GitHub's runner image does). The amd64v3 gcc
# defaults to -march=x86-64-v3 and emits AVX2 where the plain one emits none,
# and amd64v3 musl-dev's static libc is compiled that way too, so neither can
# reproduce the checked-in binaries. Say which part of the toolchain it is,
# rather than leave a byte diff to explain itself: the compilers here by their
# default -march, musl's libc further down by what comes out of the first
# program built, the only place it shows.
plain_amd64_recipe() {
	cat >&2 <<-'EOF'
	  Build them in the test image instead:
	    cargo xtask docker-test lx-expect
	  or clear the architecture variant for every apt command, as
	  .github/workflows/ci.yml does:
	    printf '#clear APT::Architecture-Variants;\n' |
	      sudo tee /etc/apt/apt.conf.d/99-plain-amd64
	    sudo apt-get update
	    sudo apt-get install -y --reinstall --allow-downgrades \
	      gcc-15 cpp-15-x86-64-linux-gnu gcc-15-x86-64-linux-gnu \
	      libgcc-15-dev binutils libc6-dev musl-tools musl-dev
	EOF
}
for probe in "$gcc" "$cc"; do
	command -v "$probe" >/dev/null 2>&1 || continue
	march=$("$probe" -Q --help=target 2>/dev/null | awk '$1 == "-march=" { print $2; exit }')
	if [ -z "$march" ] || [ "$march" = "x86-64" ]; then
		continue
	fi
	echo "user/lx/build.sh: $probe defaults to -march=$march, not x86-64." >&2
	echo "  $("$probe" --version 2>/dev/null | head -1)" >&2
	echo "  This is Ubuntu's amd64v3 build; its binaries are not the" >&2
	echo "  checked-in ones." >&2
	plain_amd64_recipe
	exit 1
done
tmp=
scratch() {
	if [ -z "$tmp" ]; then
		tmp=$(mktemp -d)
		trap 'rm -rf "$tmp"' EXIT
	fi
}
vulkan_headers() {
	if [ -z "${VULKAN_HEADERS:-}" ]; then
		scratch
		git clone -q --depth 1 --branch "$VULKAN_HEADERS_TAG" \
			https://github.com/KhronosGroup/Vulkan-Headers "$tmp/headers" 2>/dev/null ||
			{ echo "user/lx/build.sh: cannot clone Vulkan-Headers $VULKAN_HEADERS_TAG (radv_test)" >&2; exit 1; }
		VULKAN_HEADERS=$tmp/headers
	fi
	got=$(git -C "$VULKAN_HEADERS" rev-parse HEAD 2>/dev/null || echo none)
	if [ "$got" != "$VULKAN_HEADERS_COMMIT" ]; then
		echo "user/lx/build.sh: $VULKAN_HEADERS is at $got, not Vulkan-Headers $VULKAN_HEADERS_COMMIT" >&2
		exit 1
	fi
}
llama_headers() {
	if [ -n "${LLAMA_HEADERS:-}" ]; then
		return
	fi
	scratch
	echo "$LLAMA_DEBS" | while read -r pool sha; do
		[ -n "$pool" ] || continue
		deb=$tmp/$(basename "$pool")
		curl -sSfL -o "$deb" "https://archive.ubuntu.com/ubuntu/pool/$pool" ||
			{ echo "user/lx/build.sh: cannot fetch $pool (llama_test)" >&2; exit 1; }
		got=$(sha256sum "$deb" | cut -d' ' -f1)
		if [ "$got" != "$sha" ]; then
			echo "user/lx/build.sh: $pool has SHA-256 $got, not $sha" >&2
			exit 1
		fi
		dpkg-deb -x "$deb" "$tmp/llama"
	done
	LLAMA_HEADERS=$tmp/llama
}
for dir in $GLIBC_TESTS; do
	libs=
	cflags=
	[ "$dir" = gtk_test ] && libs=$GTK_LIBS
	if [ "$dir" = radv_test ]; then
		vulkan_headers
		cflags="-I$VULKAN_HEADERS/include"
	fi
	if [ "$dir" = llama_test ]; then
		llama_headers
		[ -f "$LLAMA_HEADERS/usr/include/llama/llama.h" ] ||
			{ echo "user/lx/build.sh: no usr/include/llama/llama.h in $LLAMA_HEADERS" >&2; exit 1; }
		cflags="-I$LLAMA_HEADERS/usr/include/llama -I$LLAMA_HEADERS/usr/include"
	fi
	for src in "$dir"/lib*.c; do
		[ -f "$src" ] || continue
		lib=$(basename "$src" .c)
		"$gcc" $flags -shared -fPIC -Wl,-soname,"$lib.so" -o "$out/$lib.so" "$src"
		libs="$libs -l${lib#lib}"
	done
	# $ORIGIN: the libraries are found beside the program, wherever it is.
	# --as-needed: a library only dlopen()ed (libdyn2) is not DT_NEEDED.
	link="-L$out -Wl,--as-needed $libs -Wl,-rpath,\$ORIGIN -Wl,--enable-new-dtags"
	"$gcc" $flags $cflags -no-pie -o "$out/$dir" "$dir/main.c" $link
	"$gcc" $flags $cflags -fPIE -pie -o "$out/$dir-pie" "$dir/main.c" $link
done
checked=
for dir in *_test; do
	[ -f "$dir/main.c" ] || continue
	case " $GLIBC_TESTS " in *" $dir "*) continue ;; esac
	"$cc" $flags -static -no-pie -o "$out/$dir" "$dir/main.c"
	"$cc" $flags -static-pie -fPIE -o "$out/$dir-pie" "$dir/main.c"
	# musl-dev's amd64v3 build is the second way to the wrong bytes, and the
	# -march probe above cannot see it: the libc it links in
	# (/usr/lib/x86_64-linux-musl/libc.a) was compiled for x86-64-v3
	# whatever this compiler defaults to. No checked-in binary holds a
	# VEX-encoded instruction, so the first program built says it.
	if [ -z "$checked" ] && command -v objdump >/dev/null 2>&1; then
		checked=yes
		vex=$(objdump -d "$out/$dir" |
			grep -cE '[[:space:]](vmov|vpxor|vpunpck|vzero)' || true)
		if [ "$vex" != 0 ]; then
			echo "user/lx/build.sh: $dir came out with $vex AVX" >&2
			echo "  (VEX-encoded) instructions, and no checked-in binary" >&2
			echo "  holds one. Part of this toolchain is Ubuntu's amd64v3" >&2
			echo "  build: musl-dev's static libc, which the -march probe" >&2
			echo "  at the top of this script cannot see." >&2
			plain_amd64_recipe
			exit 1
		fi
	fi
done
