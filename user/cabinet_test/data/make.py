"""Makes the cabinets cabinet_test unpacks, with Windows' makecab.exe (run
on Windows, in an empty directory: python make.py <this directory>):

- mszip.cab and lzx.cab: `one.txt`, `sub\\two.bin` (70000 bytes: three
  blocks, so that the window carries over), the empty `three.txt`, and
  `four.txt` in a folder of its own; compressed as MSZIP and as LZX.
- reserve.cab: `one.txt` and `four.txt`, with bytes set aside in the
  header (8), each folder (4) and each block (12).
"""

import os
import subprocess
import sys
import time

WORDS = [b"gala", b"cabinet", b"folder", b"block", b"window", b"carries", b"over", b"\r\n"]


def words(length):
    """The text of two.bin; the test makes the same (`Words`)."""
    out, x = bytearray(), 7
    while len(out) < length:
        x = (x * 1664525 + 1013904223) & 0xFFFFFFFF
        out += WORDS[(x >> 24) % 8] + b" "
    return bytes(out[:length])


FILES = {
    "one.txt": b"the first file\r\n",
    "sub\\two.bin": words(70000),
    "three.txt": b"",
    "four.txt": b"in a folder of its own\r\n",
}

HEAD = """.OPTION EXPLICIT
.Set CabinetNameTemplate={name}
.Set DiskDirectoryTemplate=.
.Set CompressionType={kind}
.Set Cabinet=on
.Set Compress=on
.Set MaxDiskSize=0
.Set RptFileName=nul
.Set InfFileName=nul
"""

os.makedirs("sub", exist_ok=True)
when = time.mktime((2026, 1, 2, 3, 4, 6, 0, 0, -1))
for name, data in FILES.items():
    with open(name, "wb") as f:
        f.write(data)
    os.utime(name, (when, when))

ALL = "one.txt one.txt\nsub\\two.bin sub\\two.bin\nthree.txt three.txt\n.New Folder\nfour.txt four.txt\n"
for name, kind, rest in (
    ("mszip.cab", "MSZIP", ALL),
    ("lzx.cab", "LZX\n.Set CompressionMemory=17", ALL),
    (
        "reserve.cab",
        "MSZIP",
        ".Set ReservePerCabinetSize=8\n.Set ReservePerFolderSize=4\n.Set ReservePerDataBlockSize=12\n"
        "one.txt one.txt\n.New Folder\nfour.txt four.txt\n",
    ),
):
    with open("list.ddf", "w", newline="\r\n") as f:
        f.write(HEAD.format(name=name, kind=kind) + rest)
    subprocess.run(["makecab.exe", "/F", "list.ddf"], check=True, stdout=subprocess.DEVNULL)
    with open(name, "rb") as f, open(os.path.join(sys.argv[1], name), "wb") as out:
        out.write(f.read())
