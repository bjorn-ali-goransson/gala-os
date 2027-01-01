//! `gala system update`'s parts without system calls (ROADMAP R8, ARCHITECTURE
//! "The updater"), host-tested: where the updater keeps what it trusts
//! and what it fetched (a `tuf::update::Store` over a directory of C:),
//! the command line, and what a check found. The program (`src/updater.rs`)
//! gives them winhttp for the feed, kernel32 for C: and GalaUpdate for the
//! kernel's half.
//!
//! The store, `C:\ProgramData\gala\update` by default: `root.json`,
//! `timestamp.json`, `snapshot.json`, `targets.json` (the newest of each
//! the updater trusts: TUF's rollback floor) and `blobs\<SHA-256>` (the
//! release's files, by content, each kept only once checked against the
//! signed targets). Nothing refused is written there.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::RefCell;

pub use tuf;
use tuf::update::{Error, Outcome, Remote, Store};

/// Where the store is by default.
pub const STORE: &str = "C:\\ProgramData\\gala\\update";
/// The trusted root the image ships (the feed's latest root when the
/// release was built): the updater's first trust.
pub const SHIPPED_ROOT: &str = "C:\\Windows\\System32\\gala\\update-root.json";
/// The feed's URL the image ships (one line).
pub const SHIPPED_FEED: &str = "C:\\Windows\\System32\\gala\\update-feed.txt";
/// A release's signed manifest and kernel, by their paths in the
/// machine's tree (the targets name them under the machine's directory,
/// `tuf::arch`).
pub const MANIFEST: &str = "boot/gala.manifest";
pub const KERNEL: &str = "boot/kernel";

/// The machine a release's files are for, by the native machine
/// (IsWow64Process2's IMAGE_FILE_MACHINE_*): the directory of its tree
/// in a release (`tuf::arch`). None: a machine gala has no release for.
pub fn arch_of_machine(machine: u16) -> Option<&'static str> {
    match machine {
        0x8664 => Some("x86_64"),
        0xaa64 => Some("aarch64"),
        _ => None,
    }
}

/// The file operations the store needs (gala.exe: kernel32; the tests: a
/// map).
pub trait Files {
    fn read(&mut self, path: &str) -> Option<Vec<u8>>;
    /// Writes `data` as the whole of `path` (replacing it).
    fn write(&mut self, path: &str, data: &[u8]) -> Result<(), String>;
    fn exists(&mut self, path: &str) -> bool;
    /// Makes `path` and its parents (fine if they are there).
    fn make_dirs(&mut self, path: &str) -> Result<(), String>;
}

/// The store in directory `dir`.
pub struct DiskStore<'a> {
    files: RefCell<&'a mut dyn Files>,
    dir: String,
}

impl<'a> DiskStore<'a> {
    pub fn new(files: &'a mut dyn Files, dir: &str) -> Result<DiskStore<'a>, String> {
        let dir = dir.trim_end_matches('\\').to_string();
        files.make_dirs(&format!("{dir}\\blobs"))?;
        Ok(DiskStore { files: RefCell::new(files), dir })
    }

    fn role_path(&self, role: &str) -> String {
        format!("{}\\{role}.json", self.dir)
    }

    /// Where the file of SHA-256 `sha256` is kept.
    pub fn blob_path(&self, sha256: &[u8; 32]) -> String {
        format!("{}\\blobs\\{}", self.dir, tuf::hex(sha256))
    }

    /// A kept file of the release `outcome` describes, by its path in the
    /// machine's tree (the outcome holds the machine's files alone),
    /// checked again against the targets (the disk could have changed it
    /// since).
    pub fn release_file(&self, outcome: &Outcome, path: &str) -> Result<Vec<u8>, String> {
        let t = outcome.targets.get(path).ok_or_else(|| format!("the release has no {path}"))?;
        let bytes = self
            .files
            .borrow_mut()
            .read(&self.blob_path(&t.sha256))
            .ok_or_else(|| format!("{path} is not in the store"))?;
        if tuf::Target::of(&bytes) != *t {
            return Err(format!("{path} in the store is not the release's (changed on the disk?)"));
        }
        Ok(bytes)
    }
}

impl Store for DiskStore<'_> {
    fn load(&self, role: &str) -> Option<Vec<u8>> {
        self.files.borrow_mut().read(&self.role_path(role))
    }
    fn save(&mut self, role: &str, bytes: &[u8]) -> Result<(), String> {
        let path = self.role_path(role);
        self.files.borrow_mut().write(&path, bytes)
    }
    fn has_blob(&self, sha256: &[u8; 32]) -> bool {
        let path = self.blob_path(sha256);
        self.files.borrow_mut().exists(&path)
    }
    fn put_blob(&mut self, sha256: &[u8; 32], bytes: &[u8]) -> Result<(), String> {
        let path = self.blob_path(sha256);
        self.files.borrow_mut().write(&path, bytes)
    }
}

/// What `gala system update` was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Check the feed and fetch a newer release into the store.
    Check,
    /// Check, then stage the newer release with the kernel, hand over to
    /// it, check it and commit it.
    Apply,
    /// What runs, what is staged, what the store trusts.
    Status,
}

impl Action {
    /// The action word (`gala::commands` checked it is one of three); none
    /// is a check.
    pub fn of(word: Option<&str>) -> Action {
        match word.map(str::to_ascii_lowercase).as_deref() {
            Some("apply") => Action::Apply,
            Some("status") => Action::Status,
            _ => Action::Check,
        }
    }
}

/// The feed's file `path` under `base` (one `/` between them).
pub fn feed_url(base: &str, path: &str) -> String {
    format!("{}/{path}", base.trim().trim_end_matches('/'))
}

/// What a check found, against the release that runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// The feed's release is the one that runs, or older (a machine
    /// ahead of the feed: a release from elsewhere, or a feed rebuilt).
    Current { feed: u64 },
    /// A newer release, all of its files in the store.
    Newer { release: u64 },
}

pub fn found(outcome: &Outcome, running: u64) -> Found {
    let feed = outcome.release.number;
    if feed > running { Found::Newer { release: feed } } else { Found::Current { feed } }
}

/// Runs the feed's checks (`tuf::update`) into the store in `dir`, for
/// machine `arch`'s files of the release (a release with none for it is
/// refused, `Error::NotFor`).
pub fn check(
    files: &mut dyn Files,
    dir: &str,
    remote: &mut dyn Remote,
    shipped_root: &[u8],
    now: i64,
    arch: &str,
    log: &mut dyn FnMut(&tuf::update::Event),
) -> Result<Outcome, Error> {
    let mut store = DiskStore::new(files, dir).map_err(Error::Store)?;
    tuf::update::update(remote, &mut store, shipped_root, now, Some(arch), log)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use tuf::ed25519_compact::{KeyPair, Seed};
    use tuf::{MetaFile, Release, RoleKeys, Target};

    const NOW: i64 = 1_800_000_000;
    const DAY: i64 = 86400;

    #[derive(Default)]
    struct Mem(BTreeMap<String, Vec<u8>>);

    impl Files for Mem {
        fn read(&mut self, path: &str) -> Option<Vec<u8>> {
            self.0.get(path).cloned()
        }
        fn write(&mut self, path: &str, data: &[u8]) -> Result<(), String> {
            self.0.insert(path.to_string(), data.to_vec());
            Ok(())
        }
        fn exists(&mut self, path: &str) -> bool {
            self.0.contains_key(path)
        }
        fn make_dirs(&mut self, _path: &str) -> Result<(), String> {
            Ok(())
        }
    }

    struct Feed(BTreeMap<String, Vec<u8>>);

    impl Remote for Feed {
        fn fetch(&mut self, path: &str, max: u64) -> Option<Vec<u8>> {
            self.0.get(path).filter(|b| b.len() as u64 <= max + 1).cloned()
        }
    }

    fn key(n: u8) -> KeyPair {
        KeyPair::from_seed(Seed::new([n; 32]))
    }

    /// A feed of `files` as release `release`, every role at `version`,
    /// timestamp expiring at `ts_expires`.
    fn feed(release: u64, version: u64, files: &[(&str, &[u8])], ts_expires: i64) -> Feed {
        let (r, t, s, ts) = (key(1), key(2), key(3), key(4));
        let root = tuf::root(
            1,
            NOW + 90 * DAY,
            &[
                RoleKeys { name: "root", keys: &[r.pk], threshold: 1 },
                RoleKeys { name: "targets", keys: &[t.pk], threshold: 1 },
                RoleKeys { name: "snapshot", keys: &[s.pk], threshold: 1 },
                RoleKeys { name: "timestamp", keys: &[ts.pk], threshold: 1 },
            ],
        );
        let mut m = BTreeMap::new();
        m.insert("1.root.json".to_string(), tuf::sign(&root, &[&r]));
        // x86-64's tree is `files`; aarch64's the same files, each
        // prefixed "arm " (`tuf::arch`'s layout).
        let mut trees = Vec::new();
        for arch in ["x86_64", "aarch64"] {
            let mut tree = Vec::new();
            for (p, b) in files {
                let b = if arch == "aarch64" { [b"arm ", *b].concat() } else { b.to_vec() };
                tree.push((p.to_string(), Target::of(&b)));
                m.insert(Target::of(&b).blob_path(), b);
            }
            trees.push((arch, tree));
        }
        let (arches, list) = tuf::arch::listing(&trees);
        let arches: Vec<&str> = arches.iter().map(String::as_str).collect();
        let list: Vec<(&str, Target)> = list.iter().map(|(p, t)| (p.as_str(), t.clone())).collect();
        let rel = Release { number: release, floor: release, key: None };
        let targets =
            tuf::sign(&tuf::targets_of(version, NOW + 30 * DAY, rel, &arches, &list), &[&t]);
        let snap = tuf::sign(
            &tuf::snapshot(version, NOW + 7 * DAY, &MetaFile::of(version, &targets)),
            &[&s],
        );
        let stamp =
            tuf::sign(&tuf::timestamp(version, ts_expires, &MetaFile::of(version, &snap)), &[&ts]);
        m.insert(format!("{version}.targets.json"), targets);
        m.insert(format!("{version}.snapshot.json"), snap);
        m.insert("timestamp.json".to_string(), stamp);
        Feed(m)
    }

    fn run(files: &mut Mem, f: &mut Feed) -> Result<Outcome, Error> {
        let root = f.0["1.root.json"].clone();
        check(files, "C:\\store", f, &root, NOW, "x86_64", &mut |_| {})
    }

    #[test]
    fn a_newer_release_is_kept_and_read_back() {
        let mut files = Mem::default();
        let mut f = feed(2, 1, &[(MANIFEST, b"manifest"), (KERNEL, b"kernel")], NOW + DAY);
        let outcome = run(&mut files, &mut f).unwrap();
        assert_eq!(found(&outcome, 1), Found::Newer { release: 2 });
        assert_eq!(found(&outcome, 2), Found::Current { feed: 2 });
        assert!(files.0.contains_key("C:\\store\\targets.json"));
        let store = DiskStore::new(&mut files, "C:\\store\\").unwrap();
        assert_eq!(store.release_file(&outcome, KERNEL).unwrap(), b"kernel");
        assert_eq!(store.release_file(&outcome, MANIFEST).unwrap(), b"manifest");
        assert!(store.release_file(&outcome, "boot/other").is_err());
    }

    #[test]
    fn each_machine_reads_back_its_own_files() {
        let mut f = feed(2, 1, &[(MANIFEST, b"manifest"), (KERNEL, b"kernel")], NOW + DAY);
        let root = f.0["1.root.json"].clone();
        let mut files = Mem::default();
        let o = check(&mut files, "C:\\arm", &mut f, &root, NOW, "aarch64", &mut |_| {}).unwrap();
        assert_eq!(o.machine, Some(("aarch64".into(), "aarch64/".into())));
        let store = DiskStore::new(&mut files, "C:\\arm").unwrap();
        assert_eq!(store.release_file(&o, KERNEL).unwrap(), b"arm kernel");
        assert_eq!(store.release_file(&o, MANIFEST).unwrap(), b"arm manifest");
        // Only aarch64's files were kept.
        assert!(!files.0.keys().any(|k| k.contains(&tuf::hex(&Target::of(b"kernel").sha256))));
        assert_eq!(arch_of_machine(0xaa64), Some("aarch64"));
        assert_eq!(arch_of_machine(0x8664), Some("x86_64"));
        assert_eq!(arch_of_machine(0x14c), None);
        // A machine the release has nothing for: refused, nothing kept but
        // the metadata that checked out.
        let mut files = Mem::default();
        let e = check(&mut files, "C:\\r", &mut f, &root, NOW, "riscv64", &mut |_| {}).unwrap_err();
        assert!(matches!(e, Error::NotFor(_)), "{e}");
        assert!(e.to_string().contains("no files for riscv64"), "{e}");
        assert!(!files.0.keys().any(|k| k.contains("blobs\\")), "{:?}", files.0.keys());
    }

    #[test]
    fn a_file_changed_in_the_store_is_not_taken() {
        let mut files = Mem::default();
        let mut f = feed(2, 1, &[(KERNEL, b"kernel")], NOW + DAY);
        let outcome = run(&mut files, &mut f).unwrap();
        let path = format!("C:\\store\\blobs\\{}", tuf::hex(&Target::of(b"kernel").sha256));
        files.0.insert(path, b"kerneL".to_vec());
        let store = DiskStore::new(&mut files, "C:\\store").unwrap();
        assert!(store.release_file(&outcome, KERNEL).unwrap_err().contains("not the release's"));
    }

    #[test]
    fn refusals_keep_no_file_of_the_release() {
        // A frozen feed: nothing at all is kept.
        let mut files = Mem::default();
        let mut f = feed(2, 1, &[(KERNEL, b"kernel")], NOW - DAY);
        let e = run(&mut files, &mut f).unwrap_err();
        assert!(e.to_string().contains("expired"), "{e}");
        assert!(files.0.is_empty(), "{:?}", files.0.keys().collect::<Vec<_>>());
        // A tampered file: the metadata is trusted (it checked out) but
        // the file is not kept.
        let mut files = Mem::default();
        let mut f = feed(2, 1, &[(KERNEL, b"kernel")], NOW + DAY);
        let blob = Target::of(b"kernel").blob_path();
        f.0.insert(blob, b"kerneL".to_vec());
        let e = run(&mut files, &mut f).unwrap_err();
        assert!(matches!(e, Error::Refused { .. }), "{e}");
        assert!(!files.0.keys().any(|k| k.contains("blobs")), "{:?}", files.0.keys());
    }

    #[test]
    fn the_command_line() {
        let p = |line: &str| {
            let words: Vec<Vec<u16>> =
                line.split(' ').map(|w| w.encode_utf16().collect()).collect();
            let refs: Vec<&[u16]> = words.iter().map(|w| w.as_slice()).collect();
            let p = crate::commands::parse(&refs).map_err(|_| ())?;
            let text = |name| p.at(name).map(|i| String::from_utf16_lossy(refs[i]));
            Ok::<_, ()>((p.command.id, text("action"), text("feed"), text("store")))
        };
        let (id, action, feed, store) =
            p("gala system update apply --feed http://10.0.2.100/a/ --store C:\\s").unwrap();
        assert_eq!(id, crate::commands::Id::Update);
        assert_eq!(Action::of(action.as_deref()), Action::Apply);
        assert_eq!(feed.as_deref(), Some("http://10.0.2.100/a/"));
        assert_eq!(store.as_deref(), Some("C:\\s"));
        assert_eq!(Action::of(p("gala system update").unwrap().1.as_deref()), Action::Check);
        assert_eq!(
            Action::of(p("gala system update STATUS").unwrap().1.as_deref()),
            Action::Status
        );
        assert!(p("gala system update now").is_err());
        assert!(p("gala system update --feed").is_err());
        assert_eq!(feed_url("http://h/a/", "timestamp.json"), "http://h/a/timestamp.json");
        assert_eq!(feed_url("https://h\r\n", "1.root.json"), "https://h/1.root.json");
    }
}
