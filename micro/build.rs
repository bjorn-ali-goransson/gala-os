//! The screen's font as tables, and the board's link: its linker script,
//! and the programs its flash holds. A build for the host needs only the
//! first.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use std::path::Path;
use std::{env, fs};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    font();
    faces();
    let var = |name: &str| env::var(name).unwrap_or_default();
    if var("CARGO_CFG_TARGET_OS") != "none" {
        return;
    }
    let here = env::var("CARGO_MANIFEST_DIR").expect("cargo sets it");
    let board = if env::var_os("CARGO_FEATURE_RP2350").is_some() { "rp2350" } else { "an505" };
    let script = format!("{board}.ld");
    println!("cargo:rustc-link-arg-bins=-L{here}");
    println!("cargo:rustc-link-arg-bins=-L{here}/{board}");
    println!("cargo:rustc-link-arg-bins=-T{script}");
    println!("cargo:rerun-if-changed={script}");
    println!("cargo:rerun-if-changed=sections.ld");
    println!("cargo:rerun-if-changed={board}/hot.ld");

    if env::var_os("CARGO_FEATURE_BLUETOOTH").is_some() {
        radio();
    }

    // The programs of `programs.txt`, or those GALA_MICRO_PROGRAMS names
    // (separated by commas): `user/bin/<name>.exe`,
    // or for `busybox` target/micro/busybox (busybox.sh), and for `edit`
    // Microsoft Edit, programs/edit/edit.exe or GALA_EDIT_EXE; for
    // `mines` programs/mines/mines.exe.
    println!("cargo:rerun-if-changed=programs.txt");
    println!("cargo:rerun-if-env-changed=GALA_MICRO_PROGRAMS");
    let list = env::var("GALA_MICRO_PROGRAMS")
        .unwrap_or_else(|_| fs::read_to_string("programs.txt").expect("micro/programs.txt"));
    let (mut table, mut count) = (String::new(), 0);
    for name in list.split([',', '\n']).map(str::trim).filter(|n| !n.is_empty()) {
        println!("cargo:rerun-if-env-changed=GALA_MICRO_BUSYBOX");
        println!("cargo:rerun-if-env-changed=GALA_EDIT_EXE");
        let (file, name) = match name {
            "busybox" => (
                env::var("GALA_MICRO_BUSYBOX")
                    .unwrap_or_else(|_| format!("{here}/../target/micro/busybox")),
                name.to_string(),
            ),
            "edit" => (
                env::var("GALA_EDIT_EXE")
                    .unwrap_or_else(|_| format!("{here}/programs/edit/edit.exe")),
                "edit.exe".to_string(),
            ),
            "mines" => (format!("{here}/programs/mines/mines.exe"), "mines.exe".to_string()),
            _ => (format!("{here}/../user/bin/{name}.exe"), format!("{name}.exe")),
        };
        assert!(Path::new(&file).is_file(), "gala micro's program {name}: there is no {file}");
        println!("cargo:rerun-if-changed={file}");
        table += &format!(
            "{{
                #[unsafe(link_section = \".programs\")]
                static FILE: [u8; include_bytes!({file:?}).len()] = *include_bytes!({file:?});
                Program {{ name: \"{name}\", file: &FILE }}
            }},\n"
        );
        count += 1;
    }
    assert!(count > 0, "gala micro has no program to run");
    let mut out = format!("static PROGRAMS: [Program; {count}] = [{table}];\n");
    // GALA_MICRO_NTDLL=user/bin/testntdll.dll: the ntdll they run next to.
    println!("cargo:rerun-if-env-changed=GALA_MICRO_NTDLL");
    out += &match env::var("GALA_MICRO_NTDLL") {
        Ok(name) => {
            let file = format!("{here}/../{name}");
            assert!(Path::new(&file).is_file(), "gala micro's ntdll: there is no {file}");
            println!("cargo:rerun-if-changed={file}");
            format!(
                "const NTDLL: Option<&[u8]> = {{
                    #[unsafe(link_section = \".programs\")]
                    static FILE: [u8; include_bytes!({file:?}).len()] = *include_bytes!({file:?});
                    Some(&FILE)
                }};\n"
            )
        }
        Err(_) => "const NTDLL: Option<&[u8]> = None;\n".to_string(),
    };
    fs::write(Path::new(&var("OUT_DIR")).join("programs.rs"), out).expect("writing programs.rs");
}

/// The radio's firmware, `WLAN`, `BLUETOOTH` and `NVRAM`, from where xtask
/// fetches it to. The chip takes the last, a text file of settings, with a
/// zero after each line instead, and one more at the end.
fn radio() {
    let here = env::var("CARGO_MANIFEST_DIR").expect("cargo sets it");
    let file = |name: &str| {
        let file = format!("{here}/../target/prebuilt/{name}");
        assert!(
            Path::new(&file).is_file(),
            "gala micro's radio: there is no {file} (`cargo xtask micro-test --rp2350` fetches it)"
        );
        println!("cargo:rerun-if-changed={file}");
        file
    };
    let text = fs::read_to_string(file("cyw43-nvram/nvram_rp2040.txt")).expect("the settings");
    let mut nvram = String::new();
    for line in text.lines().map(|l| l.split('#').next().unwrap_or("").trim_end()) {
        if !line.is_empty() {
            nvram += line;
            nvram.push('\0');
        }
    }
    nvram.push('\0');
    while !nvram.len().is_multiple_of(4) {
        nvram.push('\0');
    }
    let mut out = String::new();
    let mut add = |name: &str, len: usize, bytes: String| {
        out += &format!(
            "#[unsafe(link_section = \".programs\")]\nstatic {name}: [u8; {len}] = {bytes};\n"
        );
    };
    for (name, path) in
        [("WLAN", "cyw43-firmware/43439A0.bin"), ("BLUETOOTH", "cyw43-btfw/43439A0_btfw.bin")]
    {
        let path = file(path);
        let len = fs::metadata(&path).expect("the firmware").len() as usize;
        add(name, len, format!("*include_bytes!({path:?})"));
    }
    add("NVRAM", nvram.len(), format!("{:?}", nvram.as_bytes()));
    let dir = env::var("OUT_DIR").expect("cargo sets it");
    fs::write(Path::new(&dir).join("radio.rs"), out).expect("writing radio.rs");
}

/// font/spleen-8x16.bdf as `CODES`, the characters in order, and `BITS`,
/// the glyphs by their rows: glyph 0 is what stands for a character that
/// is not there, glyph n + 1 is that of `CODES[n]`. Bit 7 is on the left.
fn font() {
    const FILE: &str = "font/spleen-8x16.bdf";
    println!("cargo:rerun-if-changed={FILE}");
    let text = fs::read_to_string(FILE).expect(FILE);
    let (mut codes, mut bits) = (Vec::new(), [[0u8; 256]; 16]);
    // A box with a gap, unlike any of the font's.
    for (y, row) in bits.iter_mut().enumerate().take(12).skip(2) {
        row[0] = if y == 2 || y == 11 { 0x6e } else { 0x42 };
    }
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if let Some(code) = line.strip_prefix("ENCODING ") {
            codes.push(code.parse::<u16>().expect("a character of 16 bits"));
        } else if let Some(size) = line.strip_prefix("BBX ") {
            assert_eq!(size, "8 16 0 -4", "every glyph fills its cell");
        } else if line == "BITMAP" {
            for row in &mut bits {
                let byte = lines.next().expect("16 rows");
                row[codes.len()] = u8::from_str_radix(byte, 16).expect("a row of 8 bits");
            }
        }
    }
    assert!(codes.len() == 255 && codes.is_sorted(), "{FILE}: {} glyphs", codes.len());
    let out = format!(
        "/// The characters of glyphs 1 to 255.\npub const CODES: [u16; 255] = {codes:?};\n\
         const BITS: [[u8; 256]; 16] = {bits:?};\n"
    );
    let dir = env::var("OUT_DIR").expect("cargo sets it");
    fs::write(Path::new(&dir).join("font.rs"), out).expect("writing font.rs");
}

/// The other sizes of the font, for programs with windows: `FACES`, each
/// its size, the row its characters stand on, and the rows of the
/// characters from the space to the tilde, every row in whole bytes.
fn faces() {
    let mut out = String::from("pub const FACES: [Face; 5] = [\n");
    for (width, height) in [(6, 12), (8, 16), (12, 24), (16, 32), (32, 64)] {
        let file = format!("font/spleen-{width}x{height}.bdf");
        println!("cargo:rerun-if-changed={file}");
        let text = fs::read_to_string(&file).expect(&file);
        let below = text.lines().find_map(|l| l.strip_prefix("FONTBOUNDINGBOX "));
        let below = below.and_then(|b| b.rsplit(' ').next()?.strip_prefix('-'));
        let below: usize = below.and_then(|b| b.parse().ok()).expect("the font's box");
        let (mut bits, mut count) = (Vec::new(), 0);
        let (mut code, mut lines) = (0, text.lines());
        while let Some(line) = lines.next() {
            if let Some(c) = line.strip_prefix("ENCODING ") {
                code = c.parse().expect("a character");
            } else if line == "BITMAP" && (32..127).contains(&code) {
                count += 1;
                for _ in 0..height {
                    let row = lines.next().expect("a row");
                    assert_eq!(row.len(), usize::div_ceil(width, 8) * 2, "{file}");
                    let byte = |at| u8::from_str_radix(&row[at..at + 2], 16).expect("a row");
                    bits.extend((0..row.len()).step_by(2).map(byte));
                }
            }
        }
        assert_eq!(count, 95, "{file}");
        let ascent = height - below;
        out += &format!(
            "Face {{ width: {width}, height: {height}, ascent: {ascent}, bits: &{bits:?} }},\n"
        );
    }
    out += "];\n";
    let dir = env::var("OUT_DIR").expect("cargo sets it");
    fs::write(Path::new(&dir).join("faces.rs"), out).expect("writing faces.rs");
}
