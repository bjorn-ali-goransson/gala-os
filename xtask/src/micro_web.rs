//! `cargo xtask micro-web`: gala micro for a browser tab
//! (docs/GALA_MICRO.md "In the browser"), as the website publishes it at
//! gala-os.com/micro/: the module (`wasm/micro`), its loader, the
//! programs' own files with their licences, and `manifest.json`.

use super::wasm::{commit, fresh_dir, listed, utc_now};
use super::{Result, cargo, root, target_dir};
use std::path::{Path, PathBuf};
use std::process::Command;

const TARGET: &str = "wasm32-unknown-unknown";
const MODULE: &str = "gala_micro_web.wasm";
/// The page's side, and the Worker's, which imports it.
const LOADER: [&str; 2] = ["micro.mjs", "micro-worker.mjs"];
/// Everything a visitor gets but BusyBox: its name there, and its file.
const FILES: [(&str, &str); 6] = [
    ("edit.exe", "micro/programs/edit/edit.exe"),
    ("mines.exe", "micro/programs/mines/mines.exe"),
    ("licence-gala.txt", "LICENSE"),
    ("licence-edit.txt", "micro/programs/edit/LICENSE"),
    ("licence-mines.txt", "micro/programs/mines/LICENSE"),
    ("licence-spleen.txt", "micro/font/LICENSE"),
];

/// The module's path.
fn build() -> Result<PathBuf> {
    let mut cargo = cargo();
    cargo
        .args(["build", "--quiet", "--package=gala_micro_web", "--profile=wasm"])
        .args(["--target", TARGET, "--target-dir"])
        .arg(target_dir())
        // The standard library's own debug information is more than the
        // module; the functions' names stay, for a trap's stack.
        .env("CARGO_PROFILE_WASM_STRIP", "debuginfo");
    if !cargo.status().map_err(|e| format!("cargo: {e}"))?.success() {
        return Err("gala micro did not build for the browser (above)".into());
    }
    Ok(target_dir().join(TARGET).join("wasm").join(MODULE))
}

/// A file's name in the bundle, and the file.
type Named = (&'static str, Vec<u8>);

/// BusyBox, which `micro/busybox.sh` built, and what goes with it: its
/// licence out of the source it was built from, and musl's notice. None
/// if it was not built; without its licences the bundle is refused.
fn busybox() -> Result<Option<[Named; 3]>> {
    let binary = root().join("target/micro/busybox");
    if !binary.exists() {
        return Ok(None);
    }
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("micro-web: {p:?}: {e}"));
    let source = root().join("target/micro/busybox.tar.bz2");
    let tar = Command::new("tar")
        .arg("xjOf")
        .arg(&source)
        .arg("busybox-1.36.1/LICENSE")
        .output()
        .map_err(|e| format!("tar: {e}"))?;
    let licence = tar.stdout;
    if !tar.status.success() || !String::from_utf8_lossy(&licence).contains("GNU GENERAL PUBLIC") {
        return Err(format!("micro-web: no licence of BusyBox's in {source:?} (micro/busybox.sh)"));
    }
    let musl = std::env::var_os("MUSL_LICENCE")
        .map_or_else(|| PathBuf::from("/usr/share/doc/musl/copyright"), PathBuf::from);
    let musl = read(&musl).map_err(|e| format!("{e}: musl's licence (MUSL_LICENCE=<file>)"))?;
    Ok(Some([
        ("busybox", read(&binary)?),
        ("licence-busybox.txt", licence),
        ("licence-musl.txt", musl),
    ]))
}

pub fn page(args: &[String]) -> Result {
    let [dir] = args else { return Err("usage: cargo xtask micro-web <dir>".into()) };
    if dir.starts_with("--") {
        return Err("usage: cargo xtask micro-web <dir>".into());
    }
    let dir = PathBuf::from(dir);
    let module = build()?;
    let busybox = busybox()?;
    fresh_dir(&dir, "micro-web")?;
    let js = root().join("wasm/js");
    let files = std::iter::once((MODULE, module))
        .chain(LOADER.iter().map(|&f| (f, js.join(f))))
        .chain(FILES.iter().map(|&(name, from)| (name, root().join(from))));
    let (mut lines, mut total) = (Vec::new(), 0);
    let mut add = |name: &str, data: &[u8]| -> Result {
        lines.push(listed(&dir, name, data)?);
        total += data.len();
        Ok(())
    };
    for (name, from) in files {
        add(name, &std::fs::read(&from).map_err(|e| format!("{from:?}: {e}"))?)?;
    }
    let vi = busybox.is_some();
    for (name, data) in busybox.iter().flatten() {
        add(name, data)?;
    }
    let (commit, dirty) = commit()?;
    let manifest = format!(
        "{{\n  \"format\": 1,\n  \"commit\": \"{commit}\",\n  \"dirty\": {dirty},\n  \
         \"built\": \"{}\",\n  \"bytes\": {total},\n  \"files\": [\n{}\n  ]\n}}\n",
        utc_now(),
        lines.join(",\n"),
    );
    std::fs::write(dir.join("manifest.json"), manifest).map_err(|e| format!("{dir:?}: {e}"))?;
    let vi = if vi { "with" } else { "without BusyBox (micro/busybox.sh builds it), so without" };
    eprintln!("micro-web: {}: {total} bytes, {vi} vi; commit {commit}", dir.display());
    Ok(())
}
