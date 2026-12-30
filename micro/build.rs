//! The board's link: its linker script, and the programs its flash holds.
//! A build for the host needs neither.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use std::path::Path;
use std::{env, fs};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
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

    // The programs of `programs.txt`, or those GALA_MICRO_PROGRAMS names
    // (separated by commas): `user/bin/<name>.exe`.
    println!("cargo:rerun-if-changed=programs.txt");
    println!("cargo:rerun-if-env-changed=GALA_MICRO_PROGRAMS");
    let list = env::var("GALA_MICRO_PROGRAMS")
        .unwrap_or_else(|_| fs::read_to_string("programs.txt").expect("micro/programs.txt"));
    let (mut table, mut count) = (String::new(), 0);
    for name in list.split([',', '\n']).map(str::trim).filter(|n| !n.is_empty()) {
        let file = format!("{here}/../user/bin/{name}.exe");
        assert!(Path::new(&file).is_file(), "gala micro's program {name}: there is no {file}");
        println!("cargo:rerun-if-changed={file}");
        table += &format!(
            "{{
                #[unsafe(link_section = \".programs\")]
                static FILE: [u8; include_bytes!({file:?}).len()] = *include_bytes!({file:?});
                Program {{ name: \"{name}.exe\", file: &FILE }}
            }},\n"
        );
        count += 1;
    }
    assert!(count > 0, "gala micro has no program to run");
    let out = format!("static PROGRAMS: [Program; {count}] = [{table}];\n");
    fs::write(Path::new(&var("OUT_DIR")).join("programs.rs"), out).expect("writing programs.rs");
}
