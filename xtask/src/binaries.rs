//! `cargo xtask binaries`: what made each checked-in binary that
//! `cargo xtask export-tests` does not (WORKFLOW "Checked-in binaries").
//!
//! `user/binaries.txt` lists them, one per line: the file, then how it
//! is made.
//!
//! - `build <script> [<prebuilt file>...]`: `sh <script>` writes it
//!   (a `user/<name>/build.sh`, with the toolchains of Ubuntu 26.04's
//!   archive). `binaries --build` fetches the prebuilt files named
//!   (`target/prebuilt/...`, PREBUILT) and runs every such script; CI
//!   then requires the tree to be unchanged, so the checked-in bytes are
//!   those of a build of the checked-in source.
//! - `export-tests`: written by export-tests' derived data (outside
//!   `user/bin`, which export-tests' own lists cover).
//! - `source`: written by hand (a script, a README).
//! - `vendored`: bytes taken unmodified from elsewhere (THIRD_PARTY.md
//!   says where); nothing here builds them.
//! - `pinned <sha256> <input>...`: made by a script CI cannot run to the
//!   same bytes (the line above it says why). The SHA-256 is that of
//!   `sha256sum <file> <input>...`'s output, run from the repository
//!   root, so changing the file or any input without renewing the line
//!   fails the check, and the change says what it remade.
//!
//! `binaries` (run by `cargo xtask lint`, so before every commit) checks
//! the list against the tree: every tracked file under `user/bin` is
//! export-tests' or listed; every file export-tests writes is tracked
//! (an output nobody committed is one the Windows job never runs); every
//! tracked executable elsewhere (an `MZ` or ELF header) is listed, but
//! `user/lx/bin`'s, which `lx-expect` rebuilds; every listed file and
//! script is tracked; and every pinned line's hash holds.

use crate::Result;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

/// The list, relative to the repository root.
pub const MANIFEST: &str = "user/binaries.txt";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum How {
    Build { script: String, prebuilt: Vec<String> },
    ExportTests,
    Source,
    Vendored,
    Pinned { sha256: String, inputs: Vec<String> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub how: How,
    pub line: usize,
}

/// The entries of `text`; `#` starts a comment, blank lines are skipped.
pub fn parse(text: &str) -> Result<Vec<Entry>> {
    let mut entries: Vec<Entry> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let content = raw.split('#').next().unwrap_or("");
        let mut words = content.split_whitespace();
        let Some(path) = words.next() else { continue };
        let at = |what: &str| format!("{MANIFEST}:{line}: {what}");
        let kind = words.next().ok_or_else(|| at(&format!("{path}: no kind")))?;
        let rest: Vec<String> = words.map(str::to_string).collect();
        let how = match kind {
            "build" => {
                let (script, prebuilt) =
                    rest.split_first().ok_or_else(|| at("`build` needs a script"))?;
                if let Some(p) = prebuilt.iter().find(|p| !p.starts_with("target/prebuilt/")) {
                    return Err(at(&format!("{p}: not a target/prebuilt/ file")));
                }
                How::Build { script: script.clone(), prebuilt: prebuilt.to_vec() }
            }
            "pinned" => {
                let (sha256, inputs) =
                    rest.split_first().ok_or_else(|| at("`pinned` needs a SHA-256"))?;
                if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(at(&format!("{sha256}: not a SHA-256")));
                }
                if inputs.is_empty() {
                    return Err(at("`pinned` needs the inputs the file is made from"));
                }
                How::Pinned { sha256: sha256.to_ascii_lowercase(), inputs: inputs.to_vec() }
            }
            "export-tests" | "source" | "vendored" if !rest.is_empty() => {
                return Err(at(&format!("`{kind}` takes nothing after it")));
            }
            "export-tests" => How::ExportTests,
            "source" => How::Source,
            "vendored" => How::Vendored,
            other => return Err(at(&format!("{other}: not a kind this list knows"))),
        };
        if let Some(e) = entries.iter().find(|e| e.path == path) {
            return Err(at(&format!("{path} is listed already, on line {}", e.line)));
        }
        entries.push(Entry { path: path.to_string(), how, line });
    }
    Ok(entries)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `sha256sum <files>`'s output for `files`, read through `read`.
pub fn sums(files: &[&str], read: &dyn Fn(&str) -> Result<Vec<u8>>) -> Result<String> {
    let mut out = String::new();
    for f in files {
        out.push_str(&hex(&gala_sha256::digest(&read(f)?)));
        out.push_str("  ");
        out.push_str(f);
        out.push('\n');
    }
    Ok(out)
}

/// What is wrong with the list against the tree: `tracked` (git's index),
/// `exported` (the files export-tests writes, under `user/bin`), `head`
/// (a tracked file's first bytes) and `read` (a file's bytes, for the
/// pinned hashes). Empty when the list holds.
pub fn problems(
    entries: &[Entry],
    tracked: &BTreeSet<String>,
    exported: &BTreeSet<String>,
    head: &dyn Fn(&str) -> Vec<u8>,
    read: &dyn Fn(&str) -> Result<Vec<u8>>,
) -> Vec<String> {
    let mut out = Vec::new();
    let listed: BTreeSet<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    for e in entries {
        let at = format!("{MANIFEST}:{}: {}", e.line, e.path);
        if !tracked.contains(&e.path) {
            out.push(format!("{at}: not a tracked file"));
        }
        if exported.contains(&e.path) {
            out.push(format!("{at}: export-tests writes it, so it is not listed here"));
        }
        match &e.how {
            How::Build { script, .. } if !tracked.contains(script) => {
                out.push(format!("{at}: its script {script} is not a tracked file"));
            }
            How::Pinned { sha256, inputs } => {
                let mut files = vec![e.path.as_str()];
                files.extend(inputs.iter().map(String::as_str));
                match sums(&files, read) {
                    Ok(text) => {
                        let got = hex(&gala_sha256::digest(text.as_bytes()));
                        if &got != sha256 {
                            out.push(format!(
                                "{at}: it or an input changed: `sha256sum {}` hashes to {got}, \
                                 the list says {sha256} (remake the file with its script, then \
                                 renew the hash)",
                                files.join(" ")
                            ));
                        }
                    }
                    Err(err) => out.push(format!("{at}: {err}")),
                }
            }
            _ => {}
        }
    }
    for f in exported {
        if !tracked.contains(f) {
            out.push(format!(
                "{f}: export-tests writes it and it is not committed (`git add` it: the \
                 Windows job runs only what is checked in)"
            ));
        }
    }
    for f in tracked {
        let in_bin = f.starts_with("user/bin/");
        if in_bin && !exported.contains(f) && !listed.contains(f.as_str()) {
            out.push(format!(
                "{f}: export-tests does not write it and {MANIFEST} does not say what does"
            ));
        }
        if !in_bin && !f.starts_with("user/lx/bin/") && !listed.contains(f.as_str()) {
            let h = head(f);
            if h.starts_with(b"MZ") || h.starts_with(b"\x7fELF") {
                out.push(format!("{f}: a checked-in executable {MANIFEST} does not list"));
            }
        }
    }
    out
}

fn tracked(root: &Path) -> Result<BTreeSet<String>> {
    let out = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("git ls-files: {e}"))?;
    if !out.status.success() {
        return Err(format!("git ls-files: {}", out.status));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .split('\0')
        .filter(|f| !f.is_empty())
        .map(str::to_string)
        .collect())
}

fn entries(root: &Path) -> Result<Vec<Entry>> {
    let path = root.join(MANIFEST);
    parse(&std::fs::read_to_string(&path).map_err(|e| format!("reading {}: {e}", path.display()))?)
}

/// `cargo xtask binaries`: the list against the tree (`problems`).
/// `exported` holds export-tests' outputs relative to `user/bin`.
pub fn check(root: &Path, exported: &[String]) -> Result {
    let entries = entries(root)?;
    let exported: BTreeSet<String> = exported.iter().map(|f| format!("user/bin/{f}")).collect();
    let head = |f: &str| {
        use std::io::Read;
        let mut buf = [0u8; 4];
        let n = std::fs::File::open(root.join(f)).and_then(|mut h| h.read(&mut buf)).unwrap_or(0);
        buf[..n].to_vec()
    };
    let read = |f: &str| std::fs::read(root.join(f)).map_err(|e| format!("reading {f}: {e}"));
    let found = problems(&entries, &tracked(root)?, &exported, &head, &read);
    for p in &found {
        eprintln!("xtask: binaries: {p}");
    }
    if !found.is_empty() {
        return Err(format!("binaries: {} problem(s) with {MANIFEST} (above)", found.len()));
    }
    eprintln!(
        "xtask: binaries: {} files listed, {} from export-tests",
        entries.len(),
        exported.len()
    );
    Ok(())
}

/// The scripts `binaries --build` runs, each once, in the list's order,
/// with the prebuilt files each needs.
pub fn scripts(entries: &[Entry]) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for e in entries {
        if let How::Build { script, prebuilt } = &e.how {
            match out.iter_mut().find(|(s, _)| s == script) {
                Some((_, all)) => {
                    for p in prebuilt {
                        if !all.contains(p) {
                            all.push(p.clone());
                        }
                    }
                }
                None => out.push((script.clone(), prebuilt.clone())),
            }
        }
    }
    out
}

/// `cargo xtask binaries --build`: fetches what each script needs from
/// PREBUILT (`fetch`) and runs it with `sh` from the repository root,
/// stopping at the first that fails (naming it; its own output says why).
pub fn build(root: &Path, fetch: &dyn Fn(&str) -> Result) -> Result {
    let list = scripts(&entries(root)?);
    for (i, (script, prebuilt)) in list.iter().enumerate() {
        for p in prebuilt {
            fetch(p)?;
        }
        eprintln!("xtask: binaries: [{}/{}] sh {script}", i + 1, list.len());
        let status = Command::new("sh")
            .arg(script)
            .current_dir(root)
            .status()
            .map_err(|e| format!("sh {script}: {e}"))?;
        if !status.success() {
            return Err(format!("binaries: sh {script} failed: {status}"));
        }
    }
    eprintln!("xtask: binaries: ran {} build scripts", list.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(files: &[&str]) -> BTreeSet<String> {
        files.iter().map(|f| f.to_string()).collect()
    }

    #[test]
    fn parses_every_kind() {
        let text = "# a comment\n\
            user/bin/a.exe  build user/a/build.sh   # trailing\n\
            \n\
            user/bin/b.dll build user/b/build.sh target/prebuilt/x/y.dll\n\
            user/x/inst.exe export-tests\n\
            user/bin/README.md source\n\
            user/w/w.exe vendored\n\
            user/w/w.cab pinned ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789 user/w/make.py\n";
        let e = parse(text).unwrap();
        assert_eq!(e.len(), 6);
        assert_eq!(
            e[0],
            Entry {
                path: "user/bin/a.exe".into(),
                how: How::Build { script: "user/a/build.sh".into(), prebuilt: vec![] },
                line: 2
            }
        );
        assert_eq!(
            e[1].how,
            How::Build {
                script: "user/b/build.sh".into(),
                prebuilt: vec!["target/prebuilt/x/y.dll".into()]
            }
        );
        assert_eq!(e[2].how, How::ExportTests);
        assert_eq!(e[3].how, How::Source);
        assert_eq!(e[4].how, How::Vendored);
        assert_eq!(
            e[5].how,
            How::Pinned {
                sha256: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".into(),
                inputs: vec!["user/w/make.py".into()]
            }
        );
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        for bad in [
            "user/bin/a.exe\n",
            "user/bin/a.exe build\n",
            "user/bin/a.exe made-somehow\n",
            "user/bin/a.exe source extra\n",
            "user/bin/a.exe pinned 1234 user/a.py\n",
            "user/bin/a.exe pinned 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
            "user/bin/a.exe build user/a/build.sh /usr/lib/x.dll\n",
            "user/bin/a.exe source\nuser/bin/a.exe source\n",
        ] {
            assert!(parse(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn scripts_run_once_each_in_order() {
        let e = parse(
            "user/bin/a.exe build user/a/build.sh\n\
             user/bin/b.exe build user/b/build.sh target/prebuilt/p/1\n\
             user/bin/a2.exe build user/a/build.sh\n\
             user/bin/b2.exe build user/b/build.sh target/prebuilt/p/2\n\
             user/bin/r.md source\n",
        )
        .unwrap();
        assert_eq!(
            scripts(&e),
            vec![
                ("user/a/build.sh".to_string(), vec![]),
                (
                    "user/b/build.sh".to_string(),
                    vec!["target/prebuilt/p/1".to_string(), "target/prebuilt/p/2".to_string()]
                ),
            ]
        );
    }

    fn files(name: &str) -> Result<Vec<u8>> {
        match name {
            "user/w/w.cab" => Ok(b"cab".to_vec()),
            "user/w/make.py" => Ok(b"print(1)\n".to_vec()),
            other => Err(format!("no {other}")),
        }
    }

    fn pinned_line() -> String {
        let text = sums(&["user/w/w.cab", "user/w/make.py"], &files).unwrap();
        format!(
            "user/w/w.cab pinned {} user/w/make.py\n",
            hex(&gala_sha256::digest(text.as_bytes()))
        )
    }

    #[test]
    fn sums_are_sha256sums_output() {
        // `printf cab > user/w/w.cab; sha256sum user/w/w.cab`
        assert_eq!(
            sums(&["user/w/w.cab"], &files).unwrap(),
            "6548d955790a22925c1e23508ec4e2bffb8e45d80261b4b2c1f9d8c9b0d152b6  user/w/w.cab\n"
        );
    }

    #[test]
    fn a_complete_list_has_no_problems() {
        let text = format!(
            "user/bin/c.exe build user/c/build.sh\nuser/bin/README.md source\n{}",
            pinned_line()
        );
        let e = parse(&text).unwrap();
        let tracked = set(&[
            "user/bin/c.exe",
            "user/bin/t.exe",
            "user/bin/README.md",
            "user/c/build.sh",
            "user/c/main.c",
            "user/w/w.cab",
            "user/w/make.py",
            "user/lx/bin/x_test",
        ]);
        let head =
            |f: &str| if f.starts_with("user/lx/bin/") { b"\x7fELF".to_vec() } else { vec![] };
        let p = problems(&e, &tracked, &set(&["user/bin/t.exe"]), &head, &files);
        assert!(p.is_empty(), "{p:?}");
    }

    #[test]
    fn names_each_gap() {
        let e = parse(
            "user/bin/c.exe build user/c/build.sh\n\
             user/bin/gone.exe source\n\
             user/bin/t.exe source\n\
             user/w/w.cab pinned 0000000000000000000000000000000000000000000000000000000000000000 user/w/make.py\n",
        )
        .unwrap();
        let tracked = set(&[
            "user/bin/c.exe",
            "user/bin/t.exe",
            "user/bin/stray.exe",
            "user/w/w.cab",
            "user/w/make.py",
            "user/x/hidden.dll",
        ]);
        let head = |f: &str| if f == "user/x/hidden.dll" { b"MZ\x90\0".to_vec() } else { vec![] };
        let exported = set(&["user/bin/t.exe", "user/bin/new.exe"]);
        let p = problems(&e, &tracked, &exported, &head, &files).join("\n");
        for want in [
            "user/bin/c.exe: its script user/c/build.sh is not a tracked file",
            "user/bin/gone.exe: not a tracked file",
            "user/bin/t.exe: export-tests writes it, so it is not listed here",
            "user/w/w.cab: it or an input changed",
            "user/bin/new.exe: export-tests writes it and it is not committed",
            "user/bin/stray.exe: export-tests does not write it",
            "user/x/hidden.dll: a checked-in executable",
        ] {
            assert!(p.contains(want), "{want:?} missing from:\n{p}");
        }
        assert_eq!(p.lines().count(), 7, "{p}");
    }
}
