#!/bin/sh
# Puts the demonstration's image (cargo xtask micro-demo) and what its
# programs' licences ask for into target/micro/package, to be given to
# others: the image has Microsoft Edit (MIT), Mines (MIT), BusyBox (GPL-2.0:
# its source and how it was built), musl (MIT), the Spleen font (BSD-2-Clause),
# code of the pico-sdk (BSD-3-Clause) and the radio's firmware (Infineon's
# Permissive Binary License 1.0).
# Usage: micro/package.sh
set -eu
cd "$(dirname "$0")/.."
from=target/micro
out=$from/package
rm -rf "$out"
mkdir -p "$out/licences" "$out/busybox-source"
cp $from/gala-micro-demo.uf2 "$out/"
cp LICENSE "$out/licences/gala.txt"
cp micro/programs/edit/LICENSE "$out/licences/microsoft-edit.txt"
cp micro/programs/mines/LICENSE "$out/licences/mines.txt"
cp micro/font/LICENSE "$out/licences/spleen-font.txt"
# The notice is the one in the file that has the code.
sed -n '/^\/\/ Copyright (c) .*Raspberry Pi/,/^[^/]*$/s,^// \{0\,1\},,p' micro/src/board/rp2350/dcp.rs \
	>"$out/licences/raspberry-pi-pico-sdk.txt"
grep -q "POSSIBILITY OF SUCH DAMAGE" "$out/licences/raspberry-pi-pico-sdk.txt" || {
	echo "package.sh: no notice of the pico-sdk's in micro/src/board/rp2350/dcp.rs" >&2
	exit 1
}
cp target/prebuilt/cyw43-licence/LICENSE-permissive-binary-license-1.0.txt \
	"$out/licences/infineon-cyw43439-firmware.txt"
cp "${MUSL_LICENCE:-/usr/share/doc/musl/copyright}" "$out/licences/musl.txt"
cp $from/busybox.tar.bz2 "$out/busybox-source/busybox-1.36.1.tar.bz2"
cp micro/busybox.sh "$out/busybox-source/build.sh"
tar xjf $from/busybox.tar.bz2 -O busybox-1.36.1/LICENSE >"$out/licences/busybox.txt"
cat >"$out/README.txt" <<'EOF'
gala micro for the Raspberry Pi Pico 2 W

Hold BOOTSEL, plug in the USB cable, and copy gala-micro-demo.uf2 to the
drive that appears. The demonstration shows on the board's USB serial port
(a terminal of at least 80 by 25) and on a monitor at GP12 to GP19
(Adafruit's DVI Sock, 5957). Type into it from that terminal, or on a
Bluetooth Low Energy keyboard: put it into pairing mode, and the last row
says how it goes. It has to be paired again after the power was off.

The image holds Microsoft Edit 2.1.0 (Microsoft's own file, MIT), Mines from
Simon Tatham's Portable Puzzle Collection (MIT; unmodified), BusyBox
1.36.1 (GPL-2.0; its source and the script that built it are in
busybox-source), musl (MIT), the Spleen font (BSD-2-Clause),
arithmetic from Raspberry Pi's pico-sdk (BSD-3-Clause) and the
firmware of the board's radio, a CYW43439 (Infineon's files, unmodified,
under its Permissive Binary License 1.0: in binary form only, not to be
disassembled). Their licences are in licences/. Pass this whole folder on, not the image alone.
gala is not affiliated with Microsoft.
EOF
ls -l "$out" "$out/licences"
