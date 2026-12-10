fn main() {
    // The platform the kernel library is built for, as two cfg aliases
    // (docs/ARCHITECTURE.md "Platforms"): `metal` is the kernel itself on
    // a machine (neither gala-um's `hosted` nor the browser's `web`), and
    // `host_std` is a platform inside a host that has the standard library
    // (`hosted` or `web`; host unit tests write `any(test, host_std)`).
    // Code says which it means instead of naming one platform's feature.
    println!("cargo:rustc-check-cfg=cfg(metal)");
    println!("cargo:rustc-check-cfg=cfg(host_std)");
    let hosted = std::env::var_os("CARGO_FEATURE_HOSTED").is_some();
    let web = std::env::var_os("CARGO_FEATURE_WEB").is_some();
    if hosted && web {
        panic!("the `hosted` and `web` features are two platforms: build one at a time");
    }
    // The guest's instruction set where it is not the host's processor's:
    // the WebAssembly build runs x86-64 programs (ROADMAP WA), so its NT
    // and Linux ABIs are x86-64's, as on an x86-64 machine. Code that is
    // about the programs' registers says `guest_x64`; code about the
    // processor it runs on says `target_arch`.
    println!("cargo:rustc-check-cfg=cfg(guest_x64)");
    if matches!(std::env::var("CARGO_CFG_TARGET_ARCH").as_deref(), Ok("x86_64" | "wasm32")) {
        println!("cargo:rustc-cfg=guest_x64");
    }
    // x64 programs beside the native ones, run by the kernel's x86-64
    // interpreter (ROADMAP XT; ARCHITECTURE "x64 programs on ARM64"): on
    // aarch64 the guest ABI is a process's (ARM64's or x64's), so the NT
    // layer's x64 ABI is built there too and chosen per process. The
    // kernel's only (it implies `metal`).
    println!("cargo:rustc-check-cfg=cfg(emulates_x64)");
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64") && !hosted && !web {
        println!("cargo:rustc-cfg=emulates_x64");
    }
    if hosted || web {
        println!("cargo:rustc-cfg=host_std");
    } else {
        println!("cargo:rustc-cfg=metal");
    }
    // Only the bare-metal kernel binary uses the linker script; host unit-test
    // builds of the library link normally.
    let target = std::env::var("TARGET");
    if target.as_deref() == Ok("aarch64-unknown-none-softfloat") {
        let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
        println!("cargo:rustc-link-arg-bins=-T{dir}/linker-aarch64.ld");
    }
    if target.as_deref() == Ok("x86_64-unknown-none") {
        let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
        println!("cargo:rustc-link-arg-bins=-T{dir}/linker.ld");
        // What a hot swap of the kernel into a resumed snapshot diffs
        // builds with (SN step 1e, xtask/src/hotswap.rs): the relocations
        // kept in the output (`.rela.*`, not loaded: every absolute and
        // relative reference of the code and data), and lld's map of every
        // input section beside the binary (`kernel.map`). OUT_DIR is
        // `<profile dir>/build/kernel-<hash>/out`.
        println!("cargo:rustc-link-arg-bins=--emit-relocs");
        let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
        if let Some(profile_dir) = out.ancestors().nth(3) {
            println!("cargo:rustc-link-arg-bins=-Map={}", profile_dir.join("kernel.map").display());
        }
    }
    // SN step 1e: the kernel builds the hot swap scenarios swap into a
    // snapshot of the default one (nt::hotswap_probe), chosen by
    // `GALA_KERNEL_VARIANT`: `hotswap_v2` changes the probe's functions and
    // adds a static; `hotswap_layout` also changes a static's size
    // (refused). A cfg from here, not a cargo feature: a feature changes
    // the crate's metadata, and with it every TypeId and the code that
    // holds one, which a swap would see as changed. xtask builds them in a
    // profile of their own (`khotswap`). Never set for a release.
    println!("cargo:rustc-check-cfg=cfg(hotswap_v2)");
    println!("cargo:rustc-check-cfg=cfg(hotswap_layout)");
    println!("cargo:rerun-if-env-changed=GALA_KERNEL_VARIANT");
    match std::env::var("GALA_KERNEL_VARIANT").as_deref() {
        Ok("hotswap_v2") => println!("cargo:rustc-cfg=hotswap_v2"),
        Ok("hotswap_layout") => {
            println!("cargo:rustc-cfg=hotswap_v2");
            println!("cargo:rustc-cfg=hotswap_layout");
        }
        Ok("") | Err(_) => {}
        Ok(other) => panic!("GALA_KERNEL_VARIANT={other}: hotswap_v2 or hotswap_layout"),
    }
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=linker-aarch64.ld");
}
