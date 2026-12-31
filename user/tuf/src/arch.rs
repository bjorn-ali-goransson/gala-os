//! Which files of a release are which machine's (ARCHITECTURE "The update
//! feed", the layout).
//!
//! One release carries every machine's tree under one number (one
//! signing, one rollback floor, the same gala on each): the file at
//! `<path>` of machine `<arch>`'s tree is the target `<arch>/<path>`
//! (`x86_64/boot/kernel`, `aarch64/boot/kernel`), and the targets'
//! `custom.architectures` lists the machines. A machine takes the files
//! under its own directory and nothing else; a release that does not
//! list it has none for it, and its updater refuses it ([`NotFor`]).
//!
//! Updaters from before (the gala.exe of an x86-64 image made before
//! per-architecture releases) know no directory: they take
//! `boot/gala.manifest` and `boot/kernel` at their paths in the tree and
//! fetch every file the targets list. So a release that carries x86-64's
//! tree lists it a second time at its own paths ([`LEGACY`]): the same
//! blobs (content-addressed, nothing more is stored), so such an updater
//! still takes x86-64's release, at the price of fetching the other
//! machines' files too. A release from before (no `architectures`) is
//! x86-64's alone, at those paths.

use crate::{Target, Targets};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

/// The machines a release carries, sorted (as `custom.architectures`).
pub const ARCHITECTURES: [&str; 2] = ["aarch64", "x86_64"];
/// The machine whose tree is listed at its own paths as well, for the
/// updaters from before per-architecture releases (x86-64's: no other
/// machine had a release then).
pub const LEGACY: &str = "x86_64";

/// Whether `name` can name an architecture (a directory of the release).
pub fn valid(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The target of file `file` (its path in the tree) of machine `arch`.
pub fn path(arch: &str, file: &str) -> String {
    format!("{arch}/{file}")
}

/// A release with no files for a machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotFor {
    pub release: u64,
    pub arch: String,
    /// The machines it carries (x86-64 alone for a release from before
    /// per-architecture releases).
    pub has: Vec<String>,
    /// A release from before per-architecture releases.
    pub legacy: bool,
}

impl fmt::Display for NotFor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has: Vec<String> = self.has.iter().map(|a| format!("{a}'s")).collect();
        write!(
            f,
            "release {} has no files for {}: it carries {}{}",
            self.release,
            self.arch,
            has.join(" and "),
            if self.legacy { " (a release from before per-architecture releases)" } else { "" }
        )
    }
}

/// One machine's files of a release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Files {
    pub arch: String,
    /// Where they are among the targets: `<arch>/`, or nothing for a
    /// release from before per-architecture releases.
    pub prefix: String,
    /// Each by its path in the machine's tree (`boot/kernel`).
    pub files: BTreeMap<String, Target>,
}

impl Files {
    /// The target that is the tree's `file`.
    pub fn target_path(&self, file: &str) -> String {
        format!("{}{file}", self.prefix)
    }
    pub fn bytes(&self) -> u64 {
        self.files.values().map(|t| t.length).sum()
    }
}

/// Machine `arch`'s files of the release `t` describes.
pub fn files(t: &Targets, arch: &str) -> Result<Files, NotFor> {
    let legacy = t.architectures.is_empty();
    let prefix = if legacy {
        if arch != LEGACY {
            return Err(NotFor {
                release: t.release.number,
                arch: arch.to_string(),
                has: alloc::vec![LEGACY.to_string()],
                legacy: true,
            });
        }
        String::new()
    } else {
        if !t.architectures.iter().any(|a| a == arch) {
            return Err(NotFor {
                release: t.release.number,
                arch: arch.to_string(),
                has: t.architectures.clone(),
                legacy: false,
            });
        }
        format!("{arch}/")
    };
    let files = t
        .files
        .iter()
        .filter_map(|(p, target)| {
            p.strip_prefix(prefix.as_str()).map(|f| (f.to_string(), target.clone()))
        })
        .collect();
    Ok(Files { arch: arch.to_string(), prefix, files })
}

/// The targets of a release of `trees` (each machine's files by their
/// paths in its tree): each under its machine's directory, and
/// [`LEGACY`]'s at their own paths as well. The architectures, sorted.
pub fn listing(trees: &[(&str, Vec<(String, Target)>)]) -> (Vec<String>, Vec<(String, Target)>) {
    let mut arches: Vec<String> = trees.iter().map(|(a, _)| a.to_string()).collect();
    arches.sort();
    let mut out = Vec::new();
    for (arch, files) in trees {
        for (file, t) in files {
            out.push((path(arch, file), t.clone()));
            if *arch == LEGACY {
                out.push((file.clone(), t.clone()));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    (arches, out)
}

/// Checks that `t` is laid out as [`listing`] lays a release out: every
/// target under the directory of an architecture it lists, or (when it
/// lists [`LEGACY`]) one of that machine's files again at its own path,
/// and those exactly that machine's tree; every listed architecture with
/// files. A release from before per-architecture releases passes as it
/// is. What is wrong, else.
pub fn check(t: &Targets) -> Result<(), String> {
    if t.architectures.is_empty() {
        return Ok(());
    }
    let mut legacy = BTreeMap::new();
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    for (p, target) in &t.files {
        match t.architectures.iter().find(|a| p.starts_with(&format!("{a}/"))) {
            Some(a) => *count.entry(a.as_str()).or_default() += 1,
            None if t.architectures.iter().any(|a| a == LEGACY) => {
                legacy.insert(p.clone(), target.clone());
            }
            None => {
                return Err(format!(
                    "{p}: under no architecture's directory ({})",
                    t.architectures.join(", ")
                ));
            }
        }
    }
    for a in &t.architectures {
        if !count.contains_key(a.as_str()) {
            return Err(format!("{a} is listed but has no files"));
        }
    }
    if t.architectures.iter().any(|a| a == LEGACY) {
        let own = files(t, LEGACY).map_err(|e| e.to_string())?.files;
        if own != legacy {
            let differ = own
                .keys()
                .chain(legacy.keys())
                .find(|k| own.get(*k) != legacy.get(*k))
                .cloned()
                .unwrap_or_default();
            return Err(format!(
                "the files at their own paths are not {LEGACY}'s tree (first difference: {differ})"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Release, Target};

    fn targets(architectures: &[&str], files: &[(String, Target)]) -> Targets {
        Targets {
            version: 1,
            expires: 0,
            release: Release { number: 7, floor: 6, key: None },
            architectures: architectures.iter().map(|a| a.to_string()).collect(),
            files: files.iter().cloned().collect(),
        }
    }

    fn tree(tag: &str) -> Vec<(String, Target)> {
        ["boot/gala.manifest", "boot/kernel", "EFI/BOOT/x.EFI"]
            .iter()
            .map(|f| (f.to_string(), Target::of(format!("{tag} {f}").as_bytes())))
            .collect()
    }

    #[test]
    fn each_machine_takes_its_own_tree() {
        let (arches, list) = listing(&[("x86_64", tree("x64")), ("aarch64", tree("arm"))]);
        assert_eq!(arches, ["aarch64", "x86_64"]);
        // Each tree under its directory, x86-64's again at its own paths.
        assert_eq!(list.len(), 9);
        assert!(list.iter().any(|(p, _)| p == "aarch64/boot/kernel"));
        assert!(list.iter().any(|(p, _)| p == "x86_64/boot/kernel"));
        assert!(list.iter().any(|(p, _)| p == "boot/kernel"));
        let t = targets(&["aarch64", "x86_64"], &list);
        assert_eq!(check(&t), Ok(()));
        for (arch, tag) in [("x86_64", "x64"), ("aarch64", "arm")] {
            let f = files(&t, arch).unwrap();
            assert_eq!(f.files.len(), 3, "{arch}");
            assert_eq!(f.files["boot/kernel"], Target::of(format!("{tag} boot/kernel").as_bytes()));
            assert_eq!(f.target_path("boot/kernel"), format!("{arch}/boot/kernel"));
        }
        // What an updater from before takes: x86-64's kernel.
        let old = t.files.get("boot/kernel").unwrap();
        assert_eq!(*old, Target::of(b"x64 boot/kernel"));
    }

    #[test]
    fn a_release_without_a_machine_has_nothing_for_it() {
        let (arches, list) = listing(&[("x86_64", tree("x64"))]);
        let refs: Vec<&str> = arches.iter().map(String::as_str).collect();
        let t = targets(&refs, &list);
        assert_eq!(check(&t), Ok(()));
        let e = files(&t, "aarch64").unwrap_err();
        assert_eq!(e.to_string(), "release 7 has no files for aarch64: it carries x86_64's");
        // aarch64 alone: no files at their own paths (no updater before
        // knew aarch64), and none for x86-64.
        let (_, list) = listing(&[("aarch64", tree("arm"))]);
        assert_eq!(list.len(), 3);
        let t = targets(&["aarch64"], &list);
        assert_eq!(check(&t), Ok(()));
        assert!(files(&t, "x86_64").is_err());
    }

    #[test]
    fn a_release_from_before_is_x86_64s() {
        let t = targets(&[], &tree("x64"));
        let f = files(&t, "x86_64").unwrap();
        assert_eq!(f.prefix, "");
        assert_eq!(f.files.len(), 3);
        let e = files(&t, "aarch64").unwrap_err();
        assert!(e.legacy);
        assert!(e.to_string().contains("from before per-architecture releases"), "{e}");
        assert_eq!(check(&t), Ok(()));
    }

    #[test]
    fn a_layout_not_listings_is_refused() {
        let (_, mut list) = listing(&[("x86_64", tree("x64")), ("aarch64", tree("arm"))]);
        // x86-64's kernel at its own path is another file.
        let at = list.iter().position(|(p, _)| p == "boot/kernel").unwrap();
        list[at].1 = Target::of(b"other");
        let e = check(&targets(&["aarch64", "x86_64"], &list)).unwrap_err();
        assert!(e.contains("boot/kernel"), "{e}");
        // A file under an architecture the release does not list.
        let (_, list) = listing(&[("aarch64", tree("arm"))]);
        let mut list = list;
        list.push(("riscv64/boot/kernel".into(), Target::of(b"k")));
        let e = check(&targets(&["aarch64"], &list)).unwrap_err();
        assert!(e.contains("riscv64/boot/kernel"), "{e}");
        // A listed architecture with no files.
        let (_, list) = listing(&[("aarch64", tree("arm"))]);
        let e = check(&targets(&["aarch64", "x86_64"], &list)).unwrap_err();
        assert!(e.contains("x86_64"), "{e}");
        assert!(valid("x86_64") && valid("aarch64") && !valid("x86/64") && !valid(""));
    }
}
