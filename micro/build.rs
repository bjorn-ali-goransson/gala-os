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
    // (separated by commas): `user/bin/<name>.exe`,
    // or for `busybox` target/micro/busybox (busybox.sh), and for `edit`
    // Microsoft Edit, GALA_EDIT_EXE or target/micro/edit.exe.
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
                    .unwrap_or_else(|_| format!("{here}/../target/micro/edit.exe")),
                "edit.exe".to_string(),
            ),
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
