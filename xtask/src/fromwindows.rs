//! `--from-windows <dll>[,<dll>...]`: a boot test that ships Microsoft's
//! own copy of a DLL where gala's would go.
//!
//! What it answers: a gap that could be in one of gala's DLLs or under
//! it, in the kernel, takes one run to place. Ship the real DLL and the
//! program runs Windows' code on gala's kernel -- it gets further, and
//! what was missing was the DLL's; it stops in the same place, and what
//! was missing is under both. Word's package round trip is what asked
//! for it (ROADMAP OF): a reader and a writer of gala's own stand
//! between Word and its own documents, and no other instrument says
//! which side of them a refusal belongs to.
//!
//! What it costs: the DLL has to find what it imports. gala's DLLs carry
//! Windows' own dependencies where a program can see them (ARCHITECTURE
//! "The module graph"), so a real DLL's imports resolve the same way --
//! xmllite.dll, which imports nothing but api sets, resolves entirely to
//! gala's kernelbase, ntdll and ucrtbase ("API sets"), while one that
//! wants combase or an RPC endpoint wants everything behind it too. A
//! DLL whose imports gala has not got records `missing dll` in the
//! guest's loader and the program dies there, which is itself an answer.
//!
//! What it does not do is add a module: the file replaces the one the
//! scenario already ships under that name, and a name no module of the
//! image has changes nothing. Each replacement says so on standard
//! error, so a run that changed nothing is silent about it.
//!
//! A run like this is never a pass. Windows' DLL is not gala's; nothing
//! it does is gala doing it, and a scenario that prints what it expects
//! has had its own DLL replaced in the image the checks read. The exit
//! status says so ([`EXIT_FROM_WINDOWS`]) and the banner says so around
//! the run, as a hot swap's does.
//!
//! Where the files come from: the system's own System32, which a Windows
//! host has and WSL beside one reads through `/mnt/c` ([`system32`]).
//! `XTASK_WINDOWS_SYSTEM32` names another directory -- another build's
//! files, a mounted installation -- and CI refuses the flag outright.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::Result;

/// The result line of a run that shipped Windows' own DLLs (never a
/// pass).
pub const NOT_A_REAL_RUN: &str = "ran on Windows' own DLLs (not a real run)";

/// The exit status of a `boot-test` with `--from-windows` whose scenario
/// printed what it expects: distinct from a pass (0), a failure (1) and a
/// hot swap (3).
pub const EXIT_FROM_WINDOWS: u8 = 4;

/// The DLLs the run was told to take from Windows, by file name, once
/// the flag is read. Never set for every other run, where [`source`]
/// answers None and nothing changes.
static DLLS: OnceLock<Vec<String>> = OnceLock::new();

/// Where the files are read from: `XTASK_WINDOWS_SYSTEM32`, else the
/// system's own System32 -- as this machine mounts it, since the build
/// tree is as often in WSL beside Windows as on it.
pub fn system32() -> PathBuf {
    if let Some(dir) = std::env::var_os("XTASK_WINDOWS_SYSTEM32") {
        return PathBuf::from(dir);
    }
    if cfg!(windows) {
        PathBuf::from("C:/Windows/System32")
    } else {
        PathBuf::from("/mnt/c/Windows/System32")
    }
}

/// Reads `--from-windows <dll>[,<dll>...]`: the DLLs to take from
/// Windows, by file name. Never in CI, and never a name that is not a
/// DLL file's: what is swapped has to be a module the image ships under
/// that name.
pub fn parse_flag(args: &[String]) -> Result<Option<Vec<String>>> {
    let in_ci = std::env::var_os("CI").is_some() || std::env::var_os("GITHUB_ACTIONS").is_some();
    parse_flag_in(args, &system32(), in_ci)
}

/// [`parse_flag`] reading `dir` for the files and told whether this is
/// CI rather than reading the environment itself: the tests give a
/// directory of their own making, and they run in CI, where a parser
/// that read the environment refused the flag before it parsed anything
/// and failed every one of them. The refusal is a case of its own
/// below.
fn parse_flag_in(args: &[String], dir: &Path, in_ci: bool) -> Result<Option<Vec<String>>> {
    let Some(i) = args.iter().position(|a| a == "--from-windows") else {
        return Ok(None);
    };
    if in_ci {
        return Err("--from-windows is refused in CI: such a run is not a real run".into());
    }
    let Some(value) = args.get(i + 1).filter(|v| !v.starts_with("--")) else {
        return Err("--from-windows needs DLL file names (--from-windows xmllite.dll)".into());
    };
    let dlls: Vec<String> = value.split(',').map(|d| d.trim().to_ascii_lowercase()).collect();
    if dlls.iter().any(|d| !d.ends_with(".dll") || d.contains('/') || d.contains('\\')) {
        return Err(format!(
            "--from-windows {value}: give DLL file names (xmllite.dll,msxml6.dll)"
        ));
    }
    // Early, and with the directory in it: a run that finds the file
    // missing after it has built an image has built it for nothing.
    for dll in &dlls {
        let path = dir.join(dll);
        if !path.exists() {
            return Err(format!(
                "--from-windows {dll}: no {} (XTASK_WINDOWS_SYSTEM32 names another directory)",
                path.display()
            ));
        }
    }
    Ok(Some(dlls))
}

/// The DLLs of the flag, for the run's own lines.
pub fn label(dlls: &[String]) -> String {
    dlls.join(",")
}

/// Images made from now on take these DLLs from Windows.
pub fn set(dlls: &[String]) {
    let _ = DLLS.set(dlls.to_vec());
}

/// Where the boot image takes `file` from, when the run was told to take
/// that DLL from Windows: its copy in [`system32`], else None (gala's
/// own build, as every other run). Says so on standard error, so that
/// what a run replaced is in the run's own output and not only in the
/// command line.
pub fn source(file: &str) -> Option<PathBuf> {
    let dlls = DLLS.get()?;
    let name = Path::new(file).file_name()?.to_str()?.to_ascii_lowercase();
    if !dlls.contains(&name) {
        return None;
    }
    let path = system32().join(&name);
    let bytes = std::fs::metadata(&path).map_or(0, |m| m.len());
    eprintln!("xtask: from windows: {} ({bytes} bytes) in place of gala's {file}", path.display());
    Some(path)
}

/// The banner such a run starts and ends with (standard error).
pub fn banner(dlls: &[String]) -> String {
    let line = "!".repeat(76);
    format!(
        "{line}\n\
         !!  FROM WINDOWS (--from-windows {}): THIS IS NOT A REAL RUN.\n\
         !!  Microsoft's own copy of each of those DLLs is in the image where gala's\n\
         !!  would be, so what the program meets above the kernel is Windows' code\n\
         !!  and not this tree's. A scenario that passes here says only that the\n\
         !!  kernel carried that DLL; it says nothing about gala's. Use it to place\n\
         !!  a gap (above the kernel or below it), never to show that one is fixed.\n\
         {line}\n",
        label(dlls)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|a| (*a).to_string()).collect()
    }

    /// A directory with the named files in it, under the target
    /// directory so a test writes nothing outside the tree.
    fn dir_with(name: &str, files: &[&str]) -> PathBuf {
        let dir = crate::target_dir().join("from-windows-tests").join(name);
        std::fs::create_dir_all(&dir).expect("a directory");
        for file in files {
            std::fs::write(dir.join(file), b"MZ").expect("a file");
        }
        dir
    }

    #[test]
    fn a_run_with_no_flag_takes_nothing_from_windows() {
        let dir = dir_with("none", &[]);
        assert!(
            parse_flag_in(&args(&["boot-test", "office_word$"]), &dir, false)
                .expect("no flag")
                .is_none()
        );
    }

    #[test]
    fn the_flag_is_refused_in_ci() {
        let dir = dir_with("ci", &["xmllite.dll"]);
        let args = ["--from-windows".to_string(), "xmllite.dll".to_string()];
        let e = parse_flag_in(&args, &dir, true).expect_err("refused");
        assert!(e.to_string().contains("refused in CI"), "{e}");
        // And the same arguments are taken where it is not CI.
        assert_eq!(
            parse_flag_in(&args, &dir, false).expect("parses"),
            Some(vec!["xmllite.dll".to_string()])
        );
    }

    #[test]
    fn the_flag_takes_a_list_of_dll_names() {
        let dir = dir_with("list", &["xmllite.dll", "msxml6.dll"]);
        let dlls = parse_flag_in(
            &args(&["boot-test", "--from-windows", "xmllite.dll,MSXML6.DLL"]),
            &dir,
            false,
        )
        .expect("parses")
        .expect("a list");
        assert_eq!(dlls, ["xmllite.dll", "msxml6.dll"]);
        assert_eq!(label(&dlls), "xmllite.dll,msxml6.dll");
    }

    #[test]
    fn a_name_that_is_no_dll_file_is_refused() {
        let dir = dir_with("kernel", &[]);
        let e = parse_flag_in(&args(&["boot-test", "--from-windows", "kernel"]), &dir, false)
            .unwrap_err();
        assert!(e.contains("give DLL file names"), "{e}");
    }

    #[test]
    fn the_flag_needs_a_value() {
        let dir = dir_with("bare", &[]);
        let e = parse_flag_in(&args(&["boot-test", "--from-windows", "--release"]), &dir, false)
            .unwrap_err();
        assert!(e.contains("needs DLL file names"), "{e}");
    }

    #[test]
    fn a_file_the_directory_has_not_got_is_refused_with_its_path() {
        let dir = dir_with("empty", &[]);
        let e =
            parse_flag_in(&args(&["boot-test", "--from-windows", "nothing_here.dll"]), &dir, false)
                .unwrap_err();
        assert!(e.contains("nothing_here.dll"), "{e}");
        assert!(e.contains("XTASK_WINDOWS_SYSTEM32"), "{e}");
    }

    #[test]
    fn the_banner_says_it_is_not_a_real_run() {
        let b = banner(&["xmllite.dll".to_string()]);
        assert!(b.contains("THIS IS NOT A REAL RUN"));
        assert!(b.contains("xmllite.dll"));
    }
}
