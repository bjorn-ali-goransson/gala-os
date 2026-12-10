"""Writes user/kernel32/src/codepages/tables.rs: the single-byte code pages
kernel32 converts through and the CT_CTYPE2/CT_CTYPE3 character classes
GetStringTypeW answers (ARCHITECTURE "Code pages"), from
tools/nls_codepages.json.

That file is black-box measurement of real Windows (CLEAN_ROOM "Allowed
sources"): `python -I tools/nls_codepages.py --measure` on a Windows
machine calls MultiByteToWideChar for each of the 256 bytes of every page
named in PAGES, GetCPInfoExW for its name, and GetStringTypeW over the
whole Basic Multilingual Plane, and rewrites the file. Nothing in it is
the measuring machine's own configuration: every code page is named here,
none is read from GetACP/GetOEMCP, and CT_CTYPE2 and CT_CTYPE3 are
Unicode properties that no locale changes (measured: identical under five
thread locales).

The measurement is not Microsoft's data by another route: comparing it
with Python's own codecs for the same pages, the only differences are the
byte positions those codecs call undefined, where Windows answers the
character of the same number (and code page 20127, where it masks the
high bit). The mappings themselves are the Unicode Consortium's public
ones.

Writing the Rust needs only the JSON, so it runs anywhere and twice over
the same file gives the same bytes (WORKFLOW "Generated code"). Every
array it writes carries `#[rustfmt::skip]`, so `cargo fmt` leaves the
layout alone and CI's regenerate-and-diff is stable.

usage: python3 -I tools/nls_codepages.py > user/kernel32/src/codepages/tables.rs
       python -I tools/nls_codepages.py --measure   (on Windows)
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "nls_codepages.json")

# The single-byte code pages gala serves: the nine Windows ANSI pages, the
# OEM pages its console and ZIP paths meet, US-ASCII and the ISO 8859 parts
# that go with the ANSI ones.
PAGES = [
    1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258,
    437, 850, 852, 866, 874,
    20127, 28591, 28592, 28605,
]
UTF8 = 65001


def measure():
    """Measures the pages and the character classes on this Windows host."""
    import ctypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.MultiByteToWideChar.restype = ctypes.c_int

    def decode(cp, b):
        buf = (ctypes.c_uint16 * 8)()
        n = k32.MultiByteToWideChar(cp, 0, bytes([b]), 1, buf, 8)
        if n != 1:
            raise SystemExit(f"cp{cp} byte 0x{b:02x}: {n} units, not one")
        return buf[0]

    def name_of(cp):
        buf = ctypes.create_string_buffer(24 + 520)
        if not k32.GetCPInfoExW(cp, 0, buf):
            raise SystemExit(f"cp{cp}: GetCPInfoExW failed")
        raw = buf.raw
        got = int.from_bytes(raw[20:24], "little")
        if got != cp:
            raise SystemExit(f"cp{cp}: GetCPInfoExW answered for {got}")
        return (
            raw[24:].decode("utf-16-le").split("\x00")[0],
            int.from_bytes(raw[0:4], "little"),
            raw[4],
            int.from_bytes(raw[18:20], "little"),
        )

    def classes(kind):
        n = 0x10000
        src = (ctypes.c_uint16 * n)(*range(n))
        buf = (ctypes.c_uint16 * n)()
        if not k32.GetStringTypeW(kind, src, n, buf):
            raise SystemExit(f"GetStringTypeW({kind}) failed")
        runs = []
        for c in range(n):
            if not runs or runs[-1][1] != buf[c]:
                runs.append([c, buf[c]])
        return runs

    pages = []
    for cp in PAGES:
        name, max_char, default, udef = name_of(cp)
        if max_char != 1:
            raise SystemExit(f"cp{cp}: MaxCharSize {max_char}, not 1")
        table = [decode(cp, b) for b in range(256)]
        if table[:0x80] != list(range(0x80)):
            raise SystemExit(f"cp{cp}: bytes below 0x80 are not themselves")
        pages.append(
            {
                "cp": cp,
                "name": name,
                "default": default,
                "unicode_default": udef,
                "high": table[0x80:],
            }
        )
    name, max_char, default, udef = name_of(UTF8)
    data = {
        "comment": "Measured on real Windows by tools/nls_codepages.py --measure.",
        "pages": pages,
        "utf8": {
            "cp": UTF8,
            "name": name,
            "max": max_char,
            "default": default,
            "unicode_default": udef,
        },
        "ctype2": classes(2),
        "ctype3": classes(4),
    }
    with open(DATA, "w", newline="\n") as f:
        json.dump(data, f, indent=1, sort_keys=True)
        f.write("\n")
    print(f"wrote {DATA}", file=sys.stderr)


def emit(data):
    pages = data["pages"]
    utf8 = data["utf8"]
    print("//! The single-byte code pages kernel32 converts through and the")
    print("//! CT_CTYPE2/CT_CTYPE3 classes GetStringTypeW answers, written by")
    print("//! tools/nls_codepages.py from tools/nls_codepages.json (real")
    print("//! Windows, measured; CLEAN_ROOM). Do not edit.")
    print()
    print("/// A single-byte code page: its number, its CPINFOEXW name, the")
    print("/// characters of bytes 0x80-0xff (0x00-0x7f are themselves), and")
    print("/// the reverse map of those characters, sorted, for the narrowing")
    print("/// direction (a character below 0x80 is its own byte).")
    print("pub struct Page {")
    print("    pub cp: u32,")
    print("    pub name: &'static str,")
    print("    pub high: &'static [u16; 128],")
    print("    pub rev: &'static [(u16, u8)],")
    print("}")
    print()
    print(f"/// UTF-8's CPINFOEXW name, MaxCharSize and UnicodeDefaultChar.")
    print(f'pub const UTF8_NAME: &str = "{utf8["name"]}";')
    print(f"pub const UTF8_MAX_CHAR: u32 = {utf8['max']};")
    print(f"pub const UTF8_UNICODE_DEFAULT: u16 = 0x{utf8['unicode_default']:04x};")
    print()
    print("/// Every code page's DefaultChar and UnicodeDefaultChar, measured:")
    print("/// '?' and U+003F for each single-byte page here.")
    print(f"pub const DEFAULT_CHAR: u8 = {pages[0]['default']};")
    print(f"pub const UNICODE_DEFAULT: u16 = 0x{pages[0]['unicode_default']:04x};")
    print()
    for p in pages:
        if p["default"] != pages[0]["default"]:
            raise SystemExit(f"cp{p['cp']}: another DefaultChar")
        if p["unicode_default"] != pages[0]["unicode_default"]:
            raise SystemExit(f"cp{p['cp']}: another UnicodeDefaultChar")
        high = p["high"]
        print("#[rustfmt::skip]")
        print(f"static HIGH_{p['cp']}: [u16; 128] = [")
        for i in range(0, 128, 8):
            print("    " + " ".join(f"0x{u:04x}," for u in high[i : i + 8]))
        print("];")
        # The reverse map: the first byte of each character the high half
        # holds, sorted by character. A character below 0x80 is reached by
        # its own byte (code page 20127's high half is the low half again),
        # so it is left out.
        rev = {}
        for i, u in enumerate(high):
            if u >= 0x80 and u not in rev:
                rev[u] = 0x80 + i
        print("#[rustfmt::skip]")
        print(f"static REV_{p['cp']}: [(u16, u8); {len(rev)}] = [")
        items = sorted(rev.items())
        for i in range(0, len(items), 6):
            print(
                "    "
                + " ".join(f"(0x{u:04x}, 0x{b:02x})," for u, b in items[i : i + 6])
            )
        print("];")
        print()
    print("/// The pages, sorted by number so a lookup can bisect.")
    print("#[rustfmt::skip]")
    print(f"pub static PAGES: [Page; {len(pages)}] = [")
    for p in sorted(pages, key=lambda p: p["cp"]):
        print(
            f"    Page {{ cp: {p['cp']}, name: \"{p['name']}\", "
            f"high: &HIGH_{p['cp']}, rev: &REV_{p['cp']} }},"
        )
    print("];")
    for kind, key, ty in ((2, "ctype2", "u8"), (3, "ctype3", "u16")):
        print()
        runs = data[key]
        fmt = "0x{:02x}" if ty == "u8" else "0x{:04x}"
        print(f"/// CT_CTYPE{kind} of the Basic Multilingual Plane as runs:")
        print(f"/// (the first character of the run, its class). A character")
        print(f"/// above the plane answers as the surrogate unit it is made of.")
        print("#[rustfmt::skip]")
        print(f"pub static CTYPE{kind}: [(u16, {ty}); {len(runs)}] = [")
        for i in range(0, len(runs), 4):
            print(
                "    "
                + " ".join(
                    f"(0x{c:04x}, {fmt.format(v)})," for c, v in runs[i : i + 4]
                )
            )
        print("];")


if __name__ == "__main__":
    if "--measure" in sys.argv:
        measure()
    else:
        with open(DATA) as f:
            emit(json.load(f))
