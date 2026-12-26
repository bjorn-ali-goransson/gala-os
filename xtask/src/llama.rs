//! `cargo xtask llama`: llama.cpp built for Windows from its pinned
//! source release (pins::prebuilt LLAMA_VERSION, b8681: the version of
//! Ubuntu's libllama0 that `lx_llama_vulkan` runs; ROADMAP AMD,
//! ARCHITECTURE "llama.cpp for Windows"), with ggml's Vulkan backend, so
//! that a Windows program generates tokens through the Khronos loader as
//! user/lx/llama_test does on Linux (`llama_win_vulkan`).
//!
//! - **What is built**: CMake and Ninja with mingw-w64's win32 compilers
//!   ([`TOOLCHAIN`]), the options of Debian's ggml build where they
//!   decide what runs (shared libraries, backends loaded at run time,
//!   every CPU variant, the Vulkan backend; [`OPTIONS`]), ggml's shaders
//!   compiled to SPIR-V on the host by glslc (shaderc) through ggml's own
//!   `vulkan-shaders-gen`, which is built with the host's gcc. The
//!   backend compiles against Khronos' Vulkan-Headers (pins::prebuilt
//!   VULKAN_HEADERS_*, cloned and checked by commit) and links the
//!   loader's own `vulkan-1.dll` (PREBUILT "vulkan-runtime"; GNU ld
//!   links a DLL directly, so no import library is made).
//! - **What is kept** ([`SHIPPED`]): libllama, ggml, ggml-base, the
//!   baseline CPU variant (`ggml-cpu-x64.dll`: the one llama_test loads,
//!   whatever the processor has) and `ggml-vulkan.dll`, stripped, and
//!   mingw-w64's C++ runtime they import (`libstdc++-6.dll`,
//!   `libgcc_s_seh-1.dll`: GCC's runtime library exception), stripped
//!   too, in `bin/`.
//!
//! The build goes to `~/.cache/gala-llama/<key>/`, the key a hash of
//! everything that decides its output (the source's checksum, the
//! options, the toolchain file, the headers' commit, the loader's
//! checksum): a changed option is a new key, and CI's cache (the `llama`
//! job, keyed by `cargo xtask llama --key`) never holds a stale build.
//! The scenarios' copy is staged from there into
//! `target/prebuilt/llama-win` ([`stage`], from `fetch_prebuilt`),
//! building first when the cache has none. A failed build leaves its
//! tree in `target/llama-build` (CMake's `CMakeFiles/CMakeOutput.log`
//! and `CMakeConfigureLog.yaml` there explain a configure failure) and
//! says so; a finished one leaves `build-info.txt` beside its files
//! (key, options, compilers, glslc).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::pins::prebuilt::{
    LLAMA_SOURCE, LLAMA_VERSION, PREBUILT, VULKAN_HEADERS_COMMIT, VULKAN_HEADERS_TAG,
    VULKAN_HEADERS_URL,
};
use crate::{Result, fetch_prebuilt, root, run_cmd, target_dir};

/// The loader the Vulkan backend links (PREBUILT "vulkan-runtime"), the
/// one the scenarios ship in System32.
pub const VULKAN_LOADER: &str =
    "target/prebuilt/vulkan-runtime/VulkanRT-X64-1.4.341.0-Components/x64/vulkan-1.dll";

/// CMake's options. As Debian builds ggml 0.9.11 (Ubuntu's libggml0):
/// shared libraries, backends as modules loaded at run time
/// (GGML_BACKEND_DL), all the x86-64 CPU variants (of which
/// `ggml-cpu-x64` is kept), no native tuning, the Vulkan backend. No
/// OpenMP (Debian's CPU backend links libgomp; mingw-w64's win32
/// toolchain has no OpenMP runtime, and llama_test runs one CPU
/// thread), no libcurl or OpenSSL (no model download), none of
/// llama.cpp's programs, tests or server (llama_test is the program).
/// The build number and commit are the release's (the tarball is no git
/// repository; libllama reports them in its system info).
const OPTIONS: &[&str] = &[
    "-DCMAKE_BUILD_TYPE=Release",
    "-DBUILD_SHARED_LIBS=ON",
    "-DGGML_NATIVE=OFF",
    "-DGGML_BACKEND_DL=ON",
    "-DGGML_CPU_ALL_VARIANTS=ON",
    "-DGGML_VULKAN=ON",
    "-DGGML_OPENMP=OFF",
    "-DGGML_CCACHE=OFF",
    "-DLLAMA_CURL=OFF",
    "-DLLAMA_OPENSSL=OFF",
    "-DLLAMA_BUILD_TESTS=OFF",
    "-DLLAMA_BUILD_EXAMPLES=OFF",
    "-DLLAMA_BUILD_TOOLS=OFF",
    "-DLLAMA_BUILD_SERVER=OFF",
    "-DLLAMA_BUILD_NUMBER=8681",
    "-DLLAMA_BUILD_COMMIT=b8681",
];

/// CMake's cross toolchain: mingw-w64's win32 compilers (msvcrt, the
/// win32 thread model: no winpthreads DLL), libraries and headers from
/// its sysroot only; programs (glslc, the host's gcc for
/// vulkan-shaders-gen) from the host.
const TOOLCHAIN: &str = "set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(CMAKE_C_COMPILER x86_64-w64-mingw32-gcc-win32)
set(CMAKE_CXX_COMPILER x86_64-w64-mingw32-g++-win32)
set(CMAKE_RC_COMPILER x86_64-w64-mingw32-windres)
set(CMAKE_FIND_ROOT_PATH /usr/x86_64-w64-mingw32)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
";

/// The CMake targets built (ggml depends on every backend module, so
/// all fourteen CPU variants are built with it).
const TARGETS: &[&str] = &["llama", "ggml-cpu-x64", "ggml-vulkan"];

/// The DLLs kept, from the build's `bin/`.
pub const SHIPPED: &[&str] =
    &["libllama.dll", "ggml.dll", "ggml-base.dll", "ggml-cpu-x64.dll", "ggml-vulkan.dll"];

/// mingw-w64's C++ runtime, which every one of them imports, from the
/// compiler's own directory (`-print-file-name`).
pub const RUNTIME: &[&str] = &["libstdc++-6.dll", "libgcc_s_seh-1.dll"];

const CXX: &str = "x86_64-w64-mingw32-g++-win32";

/// `windows-<version>-<16 hex digits>`: the hash of what decides the
/// build's output.
pub fn key() -> Result<String> {
    let source = prebuilt_checksum("llama-source")?;
    let loader = prebuilt_checksum("vulkan-runtime")?;
    let mut text = format!("gala-llama 1\nwindows\n{LLAMA_VERSION} {source}\n");
    for o in OPTIONS {
        text += &format!("option {o}\n");
    }
    for t in TARGETS {
        text += &format!("target {t}\n");
    }
    for f in SHIPPED.iter().chain(RUNTIME) {
        text += &format!("ships {f}\n");
    }
    text += &format!("toolchain\n{TOOLCHAIN}\n");
    text += &format!("vulkan-headers {VULKAN_HEADERS_TAG} {VULKAN_HEADERS_COMMIT}\n");
    text += &format!("vulkan-runtime {loader}\n");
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
    Ok(format!("windows-{LLAMA_VERSION}-{hex}"))
}

fn prebuilt_checksum(name: &str) -> Result<&'static str> {
    PREBUILT
        .iter()
        .find(|p| p.name == name)
        .map(|p| p.checksum)
        .ok_or_else(|| format!("no PREBUILT {name:?}"))
}

fn cache_root() -> PathBuf {
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/root"), PathBuf::from);
    home.join(".cache/gala-llama")
}

/// `cargo xtask llama`; `--key` prints the build's key (CI's cache key)
/// and builds nothing. Builds of other keys in the cache are removed: a
/// cache CI restores by prefix would otherwise keep every old build.
pub fn cli(args: &[String]) -> Result {
    let current = key()?;
    if args.iter().any(|a| a == "--key") {
        println!("{current}");
        return Ok(());
    }
    if let Some(other) = args.first() {
        return Err(format!("usage: cargo xtask llama [--key], not {other:?}"));
    }
    if let Ok(entries) = fs::read_dir(cache_root()) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name != current {
                eprintln!("xtask: llama: removing the old build {name}");
                let _ = fs::remove_dir_all(e.path());
            }
        }
    }
    let dir = ensure()?;
    eprintln!("xtask: llama: windows build at {}", dir.display());
    Ok(())
}

/// The finished build's directory, building it first if the cache has
/// none.
pub fn ensure() -> Result<PathBuf> {
    let key = key()?;
    let out = cache_root().join(&key);
    if out.join("build-info.txt").is_file() {
        return Ok(out);
    }
    build(&key, &out)?;
    Ok(out)
}

/// Copies the build into `dir` (`target/prebuilt/llama-win`, which the
/// scenarios ship from), unless it holds that build already.
pub fn stage(dir: &Path) -> Result {
    let key = key()?;
    let marker = dir.join(format!(".built-{key}"));
    if marker.exists() {
        return Ok(());
    }
    let built = ensure()?;
    if dir.exists() {
        fs::remove_dir_all(dir).map_err(|e| format!("clearing {}: {e}", dir.display()))?;
    }
    fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    run_cmd(Command::new("cp").arg("-a").arg(built.join(".")).arg(dir))?;
    fs::write(&marker, "").map_err(|e| format!("writing {}: {e}", marker.display()))?;
    eprintln!("xtask: llama: staged {key} into {}", dir.display());
    Ok(())
}

/// The tools the build needs, and what to install when one is missing.
fn check_tools() -> Result {
    let tools = [
        "cmake",
        "ninja",
        "glslc",
        "gcc",
        "g++",
        "x86_64-w64-mingw32-gcc-win32",
        CXX,
        "x86_64-w64-mingw32-strip",
        "git",
        "tar",
    ];
    let missing: Vec<&str> = tools
        .into_iter()
        .filter(|t| {
            !Command::new("sh")
                .arg("-c")
                .arg(format!("command -v {t}"))
                .stdout(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        })
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "llama: the Windows build needs {} (Ubuntu 26.04: apt install cmake ninja-build glslc \
         g++ gcc-mingw-w64-x86-64-win32 g++-mingw-w64-x86-64-win32 git; WORKFLOW \"llama.cpp \
         for Windows\")",
        missing.join(", ")
    ))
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

/// Where `tool` is on PATH.
fn which(tool: &str) -> Result<PathBuf> {
    let out = Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {tool}"))
        .output()
        .map_err(|e| format!("sh: {e}"))?;
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if path.is_empty() { Err(format!("llama: no {tool} on PATH")) } else { Ok(path.into()) }
}

/// Where the cross compiler keeps runtime DLL `name`.
fn runtime_dll(name: &str) -> Result<PathBuf> {
    let out = Command::new(CXX)
        .arg(format!("-print-file-name={name}"))
        .output()
        .map_err(|e| format!("{CXX}: {e}"))?;
    let path = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    if path.is_absolute() && path.is_file() {
        Ok(path)
    } else {
        Err(format!("llama: {CXX} -print-file-name={name} names no file ({})", path.display()))
    }
}

fn build(key: &str, out: &Path) -> Result {
    check_tools()?;
    fetch_prebuilt(LLAMA_SOURCE)?;
    fetch_prebuilt(VULKAN_LOADER)?;
    let work = target_dir().join("llama-build");
    if work.exists() {
        fs::remove_dir_all(&work).map_err(|e| format!("clearing {}: {e}", work.display()))?;
    }
    fs::create_dir_all(&work).map_err(|e| format!("creating {}: {e}", work.display()))?;
    eprintln!("xtask: llama: building {key} in {}", work.display());
    run_cmd(
        Command::new("tar")
            .args(["--no-same-owner", "-xzf"])
            .arg(root().join(LLAMA_SOURCE))
            .arg("-C")
            .arg(&work),
    )?;
    let src = work.join(format!("llama.cpp-{LLAMA_VERSION}"));
    let headers = work.join("Vulkan-Headers");
    eprintln!("xtask: llama: cloning Vulkan-Headers {VULKAN_HEADERS_TAG}");
    run_cmd(
        Command::new("git")
            .args(["clone", "-q", "--depth", "1", "--branch", VULKAN_HEADERS_TAG])
            .arg(VULKAN_HEADERS_URL)
            .arg(&headers),
    )?;
    let head = Command::new("git")
        .arg("-C")
        .arg(&headers)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| format!("git rev-parse: {e}"))?;
    let head = String::from_utf8_lossy(&head.stdout).trim().to_string();
    if head != VULKAN_HEADERS_COMMIT {
        return Err(format!(
            "Vulkan-Headers {VULKAN_HEADERS_TAG} is at {head}, not the pinned \
             {VULKAN_HEADERS_COMMIT}"
        ));
    }
    let toolchain = work.join("mingw64.cmake");
    fs::write(&toolchain, TOOLCHAIN)
        .map_err(|e| format!("writing {}: {e}", toolchain.display()))?;
    let build_dir = work.join("build");
    let failed = |e: String| {
        format!("{e}\nxtask: llama: the Windows build failed; its tree is in {}", work.display())
    };
    run_cmd(
        Command::new("cmake")
            .arg("-S")
            .arg(&src)
            .arg("-B")
            .arg(&build_dir)
            .args(["-G", "Ninja"])
            .arg(format!("-DCMAKE_TOOLCHAIN_FILE={}", toolchain.display()))
            .args(OPTIONS)
            .arg(format!("-DVulkan_INCLUDE_DIR={}", headers.join("include").display()))
            .arg(format!("-DVulkan_LIBRARY={}", root().join(VULKAN_LOADER).display()))
            .arg(format!("-DVulkan_GLSLC_EXECUTABLE={}", which("glslc")?.display())),
    )
    .map_err(failed)?;
    run_cmd(Command::new("cmake").arg("--build").arg(&build_dir).arg("--target").args(TARGETS))
        .map_err(failed)?;
    let tmp = cache_root().join(format!("{key}.tmp"));
    if tmp.exists() {
        fs::remove_dir_all(&tmp).map_err(|e| format!("clearing {}: {e}", tmp.display()))?;
    }
    let bin = tmp.join("bin");
    fs::create_dir_all(&bin).map_err(|e| format!("creating {}: {e}", bin.display()))?;
    for f in SHIPPED {
        fs::copy(build_dir.join("bin").join(f), bin.join(f))
            .map_err(|e| failed(format!("copying {f}: {e}")))?;
        run_cmd(Command::new("x86_64-w64-mingw32-strip").arg("--strip-unneeded").arg(bin.join(f)))?;
    }
    let mut info = format!(
        "key {key}\nllama.cpp {LLAMA_VERSION} ({LLAMA_SOURCE}, sha256 {})\ncmake {}\nglslc {}\n\
         compiler {CXX}: {}\nhost compiler g++: {}\nvulkan-headers {VULKAN_HEADERS_TAG} \
         {VULKAN_HEADERS_COMMIT}\n",
        prebuilt_checksum("llama-source")?,
        version_of("cmake"),
        version_of("glslc"),
        version_of(CXX),
        version_of("g++"),
    );
    for f in RUNTIME {
        let from = runtime_dll(f)?;
        fs::copy(&from, bin.join(f)).map_err(|e| format!("copying {}: {e}", from.display()))?;
        // Ubuntu's libstdc++-6.dll keeps its symbols (26 MB; 2 stripped).
        run_cmd(Command::new("x86_64-w64-mingw32-strip").arg("--strip-unneeded").arg(bin.join(f)))?;
        info += &format!("runtime {f} from {}\n", from.display());
    }
    for o in OPTIONS {
        info += &format!("option {o}\n");
    }
    fs::write(tmp.join("build-info.txt"), info)
        .map_err(|e| format!("writing build-info.txt: {e}"))?;
    if out.exists() {
        fs::remove_dir_all(out).map_err(|e| format!("clearing {}: {e}", out.display()))?;
    }
    fs::rename(&tmp, out)
        .map_err(|e| format!("moving {} to {}: {e}", tmp.display(), out.display()))?;
    // The tree is about 1 GB: the cache keeps only the result.
    let _ = fs::remove_dir_all(&work);
    eprintln!("xtask: llama: built {key}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_names_the_version_and_a_hash() {
        let k = key().unwrap();
        let hex = k.strip_prefix(&format!("windows-{LLAMA_VERSION}-")).unwrap();
        assert_eq!(hex.len(), 16);
        assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(key().unwrap(), k);
    }

    #[test]
    fn the_source_and_loader_are_pinned() {
        assert!(LLAMA_SOURCE.ends_with(&format!("/{LLAMA_VERSION}.tar.gz")));
        assert!(prebuilt_checksum("llama-source").is_ok());
        let loader = PREBUILT.iter().find(|p| p.name == "vulkan-runtime").unwrap();
        let member = VULKAN_LOADER.strip_prefix("target/prebuilt/vulkan-runtime/").unwrap();
        assert!(loader.members.contains(&member));
    }
}
