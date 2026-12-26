//! `cargo xtask mesa`: Mesa's RADV, the Vulkan driver for AMD GPUs, built
//! from its pinned source release (pins::prebuilt MESA_VERSION; ROADMAP
//! AMD, ARCHITECTURE "RADV built from source"), for Linux and for Windows.
//!
//! - **Linux** (`linux`): RADV with ACO and no LLVM, the shared library
//!   and its loader manifest under `/usr/local` (a locally built Mesa
//!   beside the distribution's), compiled against the sysroot of
//!   pins::debs MESA_BUILD_DEBS -- Ubuntu 26.04's development packages of
//!   the libraries LINUX_ROOTS "radv" ships it with -- whatever the host
//!   has installed. Scenario `lx_radv_src` runs it.
//! - **Windows** (`windows`): the same driver cross-built with mingw-w64
//!   as a Vulkan ICD (`vulkan_radeon.dll` and its manifest), with gala's
//!   winsys (user/radv_gala: RADV's `ac_linux_drm.h` calls over
//!   GalaGpu) in place of the stubs Mesa builds for Windows, and the
//!   patches of [`PATCHES`] that make RADV take a device there.
//!
//! Each build goes to `~/.cache/gala-mesa/<key>/`, where the key is the
//! build's name, the Mesa version and a hash of everything that decides
//! its output (the source's checksum, the options, the patches, gala's
//! sources, the build packages): a changed patch or winsys source is a
//! new key, so a cache restored by CI is never a stale build (its key in
//! ci.yml hashes the same files). The scenarios' copies are staged from
//! there into `target/prebuilt/radv-src` and `target/prebuilt/radv-win`
//! (`fetch_prebuilt`), building first when the cache has none. A failed
//! build leaves its tree and `meson-logs/` in `target/mesa-build/<name>`
//! and says so; a finished one leaves `build-info.txt` beside its files
//! (key, options, patches, compilers).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::pins::debs::MESA_BUILD_DEBS;
use crate::pins::prebuilt::{
    MESA_DIRECTX_HEADERS_COMMIT, MESA_DIRECTX_HEADERS_TAG, MESA_DIRECTX_HEADERS_URL,
    MESA_SOURCE_SHA256, MESA_SOURCE_URL, MESA_VERSION,
};
use crate::{Result, fetch_deb, root, run_cmd, target_dir};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Build {
    Linux,
    Windows,
}

/// The options both builds share: RADV and nothing else of Mesa's (no
/// OpenGL, no Gallium driver, no layer, no tool), ACO without LLVM
/// (RADV's own compiler; LLVM is only its alternative back end and its
/// disassembler), no video codecs, drirc built in rather than read from
/// XML at run time (no expat), and no subproject downloaded: what the
/// release tarball carries (DirectX-Headers, which Windows builds use) or
/// nothing.
const COMMON_OPTIONS: &[&str] = &[
    "--buildtype=release",
    "-Db_ndebug=true",
    "--wrap-mode=nodownload",
    "-Dvulkan-drivers=amd",
    "-Dgallium-drivers=",
    "-Dvulkan-layers=",
    "-Dllvm=disabled",
    "-Dopengl=false",
    "-Dgles1=disabled",
    "-Dgles2=disabled",
    "-Dglx=disabled",
    "-Degl=disabled",
    "-Dgbm=disabled",
    "-Dtools=",
    "-Dvideo-codecs=",
    "-Dzstd=disabled",
    "-Dxmlconfig=disabled",
    "-Dexpat=disabled",
    "-Dvalgrind=disabled",
    "-Dlibunwind=disabled",
    "-Dlmsensors=disabled",
    "-Dbuild-tests=false",
    "-Dspirv-tools=disabled",
    "-Dallow-fallback-for=",
];

/// Linux: no window system (compute only: no X11 or Wayland WSI, so none
/// of their libraries), the shader cache with zlib as Ubuntu's has it,
/// one manifest naming the library by file name (found through the
/// loader's dlopen, LD_LIBRARY_PATH first).
const LINUX_OPTIONS: &[&str] = &[
    "--prefix=/usr/local",
    "--libdir=lib/x86_64-linux-gnu",
    "-Dplatforms=",
    "-Dvulkan-manifest-per-architecture=false",
];

/// Windows: Mesa's Windows WSI (its only platform there), no zlib and no
/// shader cache (Mesa refuses its disk cache on Windows), the manifest
/// beside the DLL (`radeon_icd.x86_64.json`, library_path
/// `.\vulkan_radeon.dll`).
const WINDOWS_OPTIONS: &[&str] = &[
    "--prefix=/gala",
    "-Dplatforms=windows",
    "-Dzlib=disabled",
    "-Dshader-cache=disabled",
    "-Dvulkan-icd-dir=bin",
];

/// gala's patches to Mesa's source (`patch -p1`), with the builds each
/// applies to, in order; each is small and says why it exists in its
/// header, and THIRD_PARTY.md lists them.
pub const PATCHES: &[(&str, &str, &[Build])] = &[
    ("addrlib-gnuc-ctz", include_str!("../mesa/addrlib-gnuc-ctz.patch"), &[Build::Windows]),
    ("gala-winsys", include_str!("../mesa/gala-winsys.patch"), &[Build::Windows]),
];

/// gala's own sources a build adds to Mesa's tree: (file in the
/// repository, path in Mesa's tree). The Windows build's are the gala
/// winsys (user/radv_gala, MIT), which the gala-winsys patch builds.
const GALA_SOURCES: &[(&str, &str, Build)] = &[
    ("user/radv_gala/gala_drm.c", "src/amd/gala/gala_drm.c", Build::Windows),
    ("user/radv_gala/gala_amdgpu.c", "src/amd/gala/gala_amdgpu.c", Build::Windows),
    ("user/radv_gala/gala_drm_internal.h", "src/amd/gala/gala_drm_internal.h", Build::Windows),
    ("user/radv_gala/include/xf86drm.h", "src/amd/gala/include/xf86drm.h", Build::Windows),
    ("user/radv_gala/include/libsync.h", "src/amd/gala/include/libsync.h", Build::Windows),
    ("user/radv_gala/include/poll.h", "src/amd/gala/include/poll.h", Build::Windows),
    ("user/radv_gala/include/sys/ioccom.h", "src/amd/gala/include/sys/ioccom.h", Build::Windows),
    ("user/radv_gala/include/sys/ioctl.h", "src/amd/gala/include/sys/ioctl.h", Build::Windows),
    ("user/radv_gala/include/sys/mman.h", "src/amd/gala/include/sys/mman.h", Build::Windows),
];

/// What the Windows build takes from the build packages (pins::debs
/// MESA_BUILD_DEBS): libdrm_amdgpu's header, which gala's winsys
/// implements (into Mesa's tree), and libdrm's table of marketing names,
/// installed beside the DLL (gala_amdgpu.c reads it there).
const WINDOWS_FROM_DEBS: &[(&str, &str)] = &[
    ("usr/include/libdrm/amdgpu.h", "src/amd/gala/libdrm/amdgpu.h"),
    ("usr/share/libdrm/amdgpu.ids", "bin/amdgpu.ids"),
];

impl Build {
    fn name(self) -> &'static str {
        match self {
            Build::Linux => "linux",
            Build::Windows => "windows",
        }
    }

    fn options(self) -> &'static [&'static str] {
        match self {
            Build::Linux => LINUX_OPTIONS,
            Build::Windows => WINDOWS_OPTIONS,
        }
    }

    fn patches(
        self,
    ) -> impl Iterator<Item = &'static (&'static str, &'static str, &'static [Build])> {
        PATCHES.iter().filter(move |p| p.2.contains(&self))
    }

    fn sources(self) -> impl Iterator<Item = &'static (&'static str, &'static str, Build)> {
        GALA_SOURCES.iter().filter(move |s| s.2 == self)
    }

    /// `<name>-<version>-<16 hex digits>`: the hash of what decides the
    /// build's output.
    pub fn key(self) -> Result<String> {
        let mut text =
            format!("gala-mesa 1\n{}\n{MESA_VERSION} {MESA_SOURCE_SHA256}\n", self.name());
        for o in COMMON_OPTIONS.iter().chain(self.options()) {
            text += &format!("option {o}\n");
        }
        for (name, patch, _) in self.patches() {
            text += &format!("patch {name}\n{patch}\n");
        }
        for (file, to, _) in self.sources() {
            let data = fs::read_to_string(root().join(file))
                .map_err(|e| format!("reading {file}: {e}"))?;
            text += &format!("source {file} {to}\n{data}\n");
        }
        for d in MESA_BUILD_DEBS {
            text += &format!("deb {} {}\n", d.pool, d.sha256);
        }
        if self == Build::Windows {
            text += &format!("directx-headers {MESA_DIRECTX_HEADERS_COMMIT}\n");
        }
        let mut child = Command::new("sha256sum")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("sha256sum: {e}"))?;
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().ok_or("sha256sum: no stdin")?;
            stdin.write_all(text.as_bytes()).map_err(|e| format!("sha256sum: {e}"))?;
        }
        let out = child.wait_with_output().map_err(|e| format!("sha256sum: {e}"))?;
        let sum = String::from_utf8_lossy(&out.stdout);
        let hex = sum.get(..16).ok_or_else(|| format!("sha256sum: {sum:?}"))?;
        Ok(format!("{}-{MESA_VERSION}-{hex}", self.name()))
    }
}

fn cache_root() -> PathBuf {
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/root"), PathBuf::from);
    home.join(".cache/gala-mesa")
}

/// `cargo xtask mesa [linux|windows]`; `--key` prints the builds' keys
/// (`<linux key>-<windows key>`: CI's cache key) and builds nothing.
/// Builds of other keys in the cache are removed: a cache CI restores by
/// prefix would otherwise keep every old build.
pub fn cli(args: &[String]) -> Result {
    if args.iter().any(|a| a == "--key") {
        println!("{}-{}", Build::Linux.key()?, Build::Windows.key()?);
        return Ok(());
    }
    let current = [Build::Linux.key()?, Build::Windows.key()?];
    if let Ok(entries) = fs::read_dir(cache_root()) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !current.contains(&name) {
                eprintln!("xtask: mesa: removing the old build {name}");
                let _ = fs::remove_dir_all(e.path());
            }
        }
    }
    let builds = match args.first().map(String::as_str) {
        None => vec![Build::Linux, Build::Windows],
        Some("linux") => vec![Build::Linux],
        Some("windows") => vec![Build::Windows],
        Some(other) => {
            return Err(format!("usage: cargo xtask mesa [linux|windows], not {other:?}"));
        }
    };
    for b in builds {
        let dir = ensure(b)?;
        eprintln!("xtask: mesa: {} build at {}", b.name(), dir.display());
    }
    Ok(())
}

/// The finished build's directory, building it first if the cache has
/// none.
pub fn ensure(b: Build) -> Result<PathBuf> {
    let key = b.key()?;
    let out = cache_root().join(&key);
    if out.join("build-info.txt").is_file() {
        return Ok(out);
    }
    build(b, &key, &out)?;
    Ok(out)
}

/// Copies build `b` into `dir` (a `target/prebuilt/<name>` directory the
/// scenarios ship from), unless it holds that build already.
pub fn stage(b: Build, dir: &Path) -> Result {
    let key = b.key()?;
    let marker = dir.join(format!(".built-{key}"));
    if marker.exists() {
        return Ok(());
    }
    let built = ensure(b)?;
    if dir.exists() {
        fs::remove_dir_all(dir).map_err(|e| format!("clearing {}: {e}", dir.display()))?;
    }
    fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    run_cmd(Command::new("cp").arg("-a").arg(built.join(".")).arg(dir))?;
    fs::write(&marker, "").map_err(|e| format!("writing {}: {e}", marker.display()))?;
    eprintln!("xtask: mesa: staged {key} into {}", dir.display());
    Ok(())
}

/// The tools a build needs, and what to install when one is missing.
fn check_tools(b: Build) -> Result {
    let mut missing = Vec::new();
    let mut tools = vec!["meson", "ninja", "glslangValidator", "python3", "patch", "tar"];
    match b {
        Build::Linux => tools.extend(["cc", "c++", "dpkg-deb"]),
        Build::Windows => tools.extend([
            "x86_64-w64-mingw32-gcc-win32",
            "x86_64-w64-mingw32-g++-win32",
            "dpkg-deb",
            "git",
        ]),
    }
    for t in tools {
        let found = Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {t}"))
            .stdout(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !found {
            missing.push(t);
        }
    }
    // Mesa's generators are Python with Mako and PyYAML.
    let mako = Command::new("python3")
        .args(["-c", "import mako, yaml"])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !mako {
        missing.push("python3's mako and yaml modules");
    }
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "mesa: {} build needs {} (Ubuntu: apt install meson ninja-build glslang-tools \
         python3-mako python3-yaml python3-packaging{}; WORKFLOW \"RADV built from source\")",
        b.name(),
        missing.join(", "),
        if b == Build::Windows { " g++-mingw-w64-x86-64-win32" } else { "" }
    ))
}

/// The pinned source tarball, fetched once into `target/prebuilt/mesa-source`.
fn source_tarball() -> Result<PathBuf> {
    let dir = root().join("target/prebuilt/mesa-source");
    fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    let tarball = dir.join(format!("mesa-{MESA_VERSION}.tar.xz"));
    let sum = |p: &Path| -> String {
        Command::new("sha256sum")
            .arg(p)
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_string()
            })
            .unwrap_or_default()
    };
    if tarball.exists() && sum(&tarball) == MESA_SOURCE_SHA256 {
        return Ok(tarball);
    }
    let part = dir.join(format!("mesa-{MESA_VERSION}.tar.xz.part"));
    eprintln!("xtask: mesa: fetching {MESA_SOURCE_URL}");
    run_cmd(Command::new("curl").args(["-sSfL", "-o"]).arg(&part).arg(MESA_SOURCE_URL))?;
    let got = sum(&part);
    if got != MESA_SOURCE_SHA256 {
        let _ = fs::remove_file(&part);
        return Err(format!(
            "{MESA_SOURCE_URL}: SHA-256 {got}, not the pinned {MESA_SOURCE_SHA256}"
        ));
    }
    fs::rename(&part, &tarball).map_err(|e| format!("moving {}: {e}", part.display()))?;
    Ok(tarball)
}

/// The first line a tool prints for `--version` (build-info.txt).
fn version_of(tool: &str) -> String {
    Command::new(tool)
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).lines().next().map(str::to_string))
        .unwrap_or_else(|| "unknown".into())
}

const CROSS_FILE: &str = "[binaries]
c = 'x86_64-w64-mingw32-gcc-win32'
cpp = 'x86_64-w64-mingw32-g++-win32'
ar = 'x86_64-w64-mingw32-ar'
strip = 'x86_64-w64-mingw32-strip'
windres = 'x86_64-w64-mingw32-windres'
pkg-config = 'false'

[host_machine]
system = 'windows'
cpu_family = 'x86_64'
cpu = 'x86_64'
endian = 'little'
";

fn build(b: Build, key: &str, out: &Path) -> Result {
    check_tools(b)?;
    let tarball = source_tarball()?;
    let work = target_dir().join("mesa-build").join(b.name());
    if work.exists() {
        fs::remove_dir_all(&work).map_err(|e| format!("clearing {}: {e}", work.display()))?;
    }
    fs::create_dir_all(&work).map_err(|e| format!("creating {}: {e}", work.display()))?;
    eprintln!("xtask: mesa: building {key} in {}", work.display());
    run_cmd(
        Command::new("tar").args(["--no-same-owner", "-xJf"]).arg(&tarball).arg("-C").arg(&work),
    )?;
    let src = work.join(format!("mesa-{MESA_VERSION}"));
    for (name, patch, _) in b.patches() {
        let file = work.join(format!("{name}.patch"));
        fs::write(&file, patch).map_err(|e| format!("writing {}: {e}", file.display()))?;
        eprintln!("xtask: mesa: applying {name}.patch");
        run_cmd(
            Command::new("patch")
                .args(["-p1", "--forward", "--quiet", "-d"])
                .arg(&src)
                .arg("-i")
                .arg(&file),
        )?;
    }
    for (file, to, _) in b.sources() {
        let dest = src.join(to);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("creating {}: {e}", parent.display()))?;
        }
        fs::copy(root().join(file), &dest).map_err(|e| format!("copying {file}: {e}"))?;
    }
    // The build packages, unpacked: the Linux build's sysroot, the
    // Windows build's libdrm files.
    let sysroot = work.join("sysroot");
    fs::create_dir_all(&sysroot).map_err(|e| format!("creating {}: {e}", sysroot.display()))?;
    for d in MESA_BUILD_DEBS {
        let (deb, _) = fetch_deb(d, false)?;
        run_cmd(Command::new("dpkg-deb").arg("-x").arg(&deb).arg(&sysroot))?;
    }
    if b == Build::Windows {
        // The subproject Mesa's wrap would clone, at the pinned commit.
        let dx = src.join("subprojects/DirectX-Headers-1.0");
        eprintln!("xtask: mesa: cloning DirectX-Headers {MESA_DIRECTX_HEADERS_TAG}");
        run_cmd(
            Command::new("git")
                .args(["clone", "-q", "--depth", "1", "--branch", MESA_DIRECTX_HEADERS_TAG])
                .arg(MESA_DIRECTX_HEADERS_URL)
                .arg(&dx),
        )?;
        let head = Command::new("git")
            .arg("-C")
            .arg(&dx)
            .args(["rev-parse", "HEAD"])
            .output()
            .map_err(|e| format!("git rev-parse: {e}"))?;
        let head = String::from_utf8_lossy(&head.stdout).trim().to_string();
        if head != MESA_DIRECTX_HEADERS_COMMIT {
            return Err(format!(
                "DirectX-Headers {MESA_DIRECTX_HEADERS_TAG} is at {head}, not the pinned \
                 {MESA_DIRECTX_HEADERS_COMMIT}"
            ));
        }
        for (from, to) in WINDOWS_FROM_DEBS.iter().filter(|f| f.1.starts_with("src/")) {
            let dest = src.join(to);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("creating {}: {e}", parent.display()))?;
            }
            fs::copy(sysroot.join(from), &dest).map_err(|e| format!("copying {from}: {e}"))?;
        }
    }
    let build_dir = work.join("build");
    let mut setup = Command::new("meson");
    setup.arg("setup").arg(&build_dir).arg(&src).args(COMMON_OPTIONS).args(b.options());
    match b {
        Build::Linux => {
            setup
                .env("PKG_CONFIG_SYSROOT_DIR", &sysroot)
                .env("PKG_CONFIG_LIBDIR", sysroot.join("usr/lib/x86_64-linux-gnu/pkgconfig"))
                .env_remove("PKG_CONFIG_PATH");
        }
        Build::Windows => {
            let cross = work.join("mingw64.txt");
            fs::write(&cross, CROSS_FILE)
                .map_err(|e| format!("writing {}: {e}", cross.display()))?;
            setup.arg("--cross-file").arg(&cross);
        }
    }
    let failed = |e: String| {
        format!(
            "{e}\nxtask: mesa: the {} build failed; its tree and meson-logs/ are in {}",
            b.name(),
            work.display()
        )
    };
    run_cmd(&mut setup).map_err(failed)?;
    run_cmd(Command::new("ninja").arg("-C").arg(&build_dir)).map_err(failed)?;
    let tmp = cache_root().join(format!("{key}.tmp"));
    if tmp.exists() {
        fs::remove_dir_all(&tmp).map_err(|e| format!("clearing {}: {e}", tmp.display()))?;
    }
    match b {
        Build::Linux => {
            run_cmd(
                Command::new("meson")
                    .args(["install", "--quiet", "--strip", "-C"])
                    .arg(&build_dir)
                    .arg("--destdir")
                    .arg(&tmp),
            )
            .map_err(failed)?;
        }
        Build::Windows => {
            let bin = tmp.join("bin");
            fs::create_dir_all(&bin).map_err(|e| format!("creating {}: {e}", bin.display()))?;
            let vk = build_dir.join("src/amd/vulkan");
            for f in ["vulkan_radeon.dll", "radeon_icd.x86_64.json"] {
                fs::copy(vk.join(f), bin.join(f))
                    .map_err(|e| failed(format!("copying {f}: {e}")))?;
            }
            for (from, to) in WINDOWS_FROM_DEBS.iter().filter(|f| f.1.starts_with("bin/")) {
                fs::copy(sysroot.join(from), tmp.join(to))
                    .map_err(|e| format!("copying {from}: {e}"))?;
            }
            run_cmd(
                Command::new("x86_64-w64-mingw32-strip")
                    .arg("--strip-unneeded")
                    .arg(bin.join("vulkan_radeon.dll")),
            )?;
        }
    }
    let mut info = format!(
        "key {key}\nmesa {MESA_VERSION} ({MESA_SOURCE_URL}, sha256 {MESA_SOURCE_SHA256})\nmeson {}\n",
        version_of("meson")
    );
    let compilers: &[&str] = match b {
        Build::Linux => &["cc", "c++"],
        Build::Windows => &["x86_64-w64-mingw32-gcc-win32", "x86_64-w64-mingw32-g++-win32"],
    };
    for c in compilers {
        info += &format!("compiler {c}: {}\n", version_of(c));
    }
    for o in COMMON_OPTIONS.iter().chain(b.options()) {
        info += &format!("option {o}\n");
    }
    for (name, _, _) in b.patches() {
        info += &format!("patch {name}\n");
    }
    for (file, to, _) in b.sources() {
        info += &format!("source {file} -> {to}\n");
    }
    fs::write(tmp.join("build-info.txt"), info)
        .map_err(|e| format!("writing build-info.txt: {e}"))?;
    if out.exists() {
        fs::remove_dir_all(out).map_err(|e| format!("clearing {}: {e}", out.display()))?;
    }
    fs::create_dir_all(cache_root()).map_err(|e| format!("creating the cache: {e}"))?;
    fs::rename(&tmp, out)
        .map_err(|e| format!("moving {} to {}: {e}", tmp.display(), out.display()))?;
    // The tree is about 1.5 GB: the cache keeps only the result.
    let _ = fs::remove_dir_all(&work);
    eprintln!("xtask: mesa: built {key}");
    Ok(())
}
