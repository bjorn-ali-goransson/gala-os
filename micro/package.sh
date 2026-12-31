#!/bin/sh
# Puts the demonstration's image (cargo xtask micro-demo) and what its
# programs' licences ask for into target/micro/package, to be given to
# others: the image has Microsoft Edit (MIT), BusyBox (GPL-2.0: its source
# and how it was built), musl (MIT) and the Spleen font (BSD-2-Clause).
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
cp micro/font/LICENSE "$out/licences/spleen-font.txt"
cp "${MUSL_LICENCE:-/usr/share/doc/musl/copyright}" "$out/licences/musl.txt"
cp $from/busybox.tar.bz2 "$out/busybox-source/busybox-1.36.1.tar.bz2"
cp micro/busybox.sh "$out/busybox-source/build.sh"
tar xjf $from/busybox.tar.bz2 -O busybox-1.36.1/LICENSE >"$out/licences/busybox.txt"
cat >"$out/README.txt" <<'EOF'
gala micro for the Raspberry Pi Pico 2 W

Hold BOOTSEL, plug in the USB cable, and copy gala-micro-demo.uf2 to the
drive that appears. The demonstration shows on the board's USB serial port
(a terminal of at least 80 by 25) and on a monitor at GP12 to GP19
(Adafruit's DVI Sock, 5957).

The image holds Microsoft Edit 2.1.0 (Microsoft's own file, MIT), BusyBox
1.36.1 (GPL-2.0; its source and the script that built it are in
busybox-source), musl (MIT) and the Spleen font (BSD-2-Clause). Their
licences are in licences/. Pass this whole folder on, not the image alone.
gala is not affiliated with Microsoft.
EOF
ls -l "$out" "$out/licences"
