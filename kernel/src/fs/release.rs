//! The releases on the boot volume (ROADMAP R9 "Next" 7, ARCHITECTURE
//! "The boot volume" and "The updater"): an installed disk's EFI system
//! partition keeps each release's files in a directory of its own,
//! `/gala/<release>/` (the release's tree as it is: `boot/`, `EFI/`), and
//! the loader's directories (`EFI/BOOT`, `EFI/gala`, `boot/limine`) hold
//! only the loader and the config sealed with it, whose paths name that
//! directory. A new release is written beside the one that runs, checked
//! against its signed lists, and the loader switched to it in one
//! sector's write a loader directory: cut short at any point, the volume
//! boots the old release or the new one, whole.
//!
//! The order (`Step`, each a power-cut failpoint, `failpoint=power_cut`):
//! 1. the new release's files written into `/gala/<new>/` (`write_file`),
//!    each checked by the caller before it is written; a file already
//!    there with its size and hash is kept (an interrupted install goes
//!    on where it stopped);
//! 2. after the handover and the new kernel's self-check: every file
//!    read back and checked again (`check_release`), then beside each
//!    loader directory a new one (`<NAME>.NXT`, its entry in the sector
//!    of the old one's) with the new loader and config (`prepare`);
//! 3. each loader directory exchanged with its new one (`switch`: one
//!    sector's write each, between barriers);
//! 4. the caller raises the rollback floor;
//! 5. the old loaders (now under `.NXT`) and the releases no longer
//!    wanted removed (`clean`).
//!
//! Generic over `fatwrite::Io`, so the host tests run it over volumes
//! the installer's writer makes, cut short after every write.

use super::fatwrite::{self, Io, Stamp, Writer};
use crate::mm::heap::TryVec;
use crate::trust::manifest::{self, Manifest};
use crate::trust::{pages, sha256};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

/// The directory the releases' directories are in, in the volume's root.
pub const RELEASES: &str = "gala";
/// The loader's config in a loader directory.
pub const CONFIG: &str = "limine.conf";
/// Limine's BIOS stage in a BIOS loader directory.
pub const BIOS_STAGE: &str = "limine-bios.sys";
/// The UEFI loaders gala ships (the firmware's removable-media names).
pub const EFI_NAMES: [&str; 2] = ["BOOTX64.EFI", "BOOTAA64.EFI"];
/// Where a release's tree keeps an installed disk's config and BIOS
/// stage (xtask's `trust::DISK_DIR`), and its UEFI loader.
pub const DISK_DIR: &str = "boot/limine/disk";
pub const TREE_EFI_DIR: &str = "EFI/BOOT";

/// What kind of loader a loader directory holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A UEFI loader and its config beside it (Limine reads the config
    /// next to its executable first).
    Uefi,
    /// Limine's BIOS stage and its config (`/boot/limine`).
    Bios,
}

/// Where gala's loaders may be: the parent directory, the directory, its
/// kind. A directory is gala's when it holds `CONFIG` and its loader.
pub const LOADER_DIRS: [(&str, &str, Kind); 3] =
    [("EFI", "BOOT", Kind::Uefi), ("EFI", "gala", Kind::Uefi), ("boot", "limine", Kind::Bios)];

/// A path built in place (no allocation), up to 320 bytes.
#[derive(Clone, Copy)]
pub struct Path {
    buf: [u8; 320],
    len: usize,
}

impl Path {
    pub fn new() -> Path {
        Path { buf: [0; 320], len: 0 }
    }

    /// `/gala/<release>`.
    pub fn release(release: u64) -> Path {
        let mut p = Path::new();
        p.push("/");
        p.push(RELEASES);
        p.push("/");
        p.number(release);
        p
    }

    /// `/gala/<release>/<tree>` (`tree` with or without a leading slash).
    pub fn in_release(release: u64, tree: &str) -> Option<Path> {
        let mut p = Path::release(release);
        p.push("/");
        p.push(tree.trim_start_matches('/')).then_some(p)
    }

    /// Appends `s`; false (and nothing appended) when it does not fit.
    pub fn push(&mut self, s: &str) -> bool {
        let end = self.len + s.len();
        if end > self.buf.len() {
            return false;
        }
        self.buf[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        true
    }

    /// Appends `n` in decimal.
    pub fn number(&mut self, mut n: u64) {
        let mut digits = [0u8; 20];
        let mut i = digits.len();
        loop {
            i -= 1;
            digits[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        // ASCII digits: valid UTF-8.
        self.push(core::str::from_utf8(&digits[i..]).unwrap_or("0"));
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl Default for Path {
    fn default() -> Path {
        Path::new()
    }
}

impl fmt::Debug for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A step of an install and its switch, numbered in order across both
/// kernels (the power-cut failpoint's occurrence number:
/// `failpoint=power_cut:nth:<step>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    FirstFile = 1,
    HalfFiles = 2,
    FilesWritten = 3,
    Checked = 4,
    LoadersWritten = 5,
    Switched = 6,
    FloorRaised = 7,
    HalfRemoved = 8,
}

impl Step {
    pub const ALL: [Step; 8] = [
        Step::FirstFile,
        Step::HalfFiles,
        Step::FilesWritten,
        Step::Checked,
        Step::LoadersWritten,
        Step::Switched,
        Step::FloorRaised,
        Step::HalfRemoved,
    ];

    pub fn number(self) -> u64 {
        self as u64
    }

    /// Where the install is when the step is reached.
    pub fn text(self) -> &'static str {
        match self {
            Step::FirstFile => "before the release's first file is written",
            Step::HalfFiles => "with half of the release's files written",
            Step::FilesWritten => "with every file of the release written, before the handover",
            Step::Checked => {
                "with the release's files read back and checked, before its loaders are written"
            }
            Step::LoadersWritten => {
                "with the new loaders written beside the old ones, before the switch"
            }
            Step::Switched => "with the first loader directory switched, before the rollback floor",
            Step::FloorRaised => {
                "with the rollback floor raised, before the old release is removed"
            }
            Step::HalfRemoved => "with the old release partly removed",
        }
    }
}

/// Why a release on the volume does not check out, or could not be
/// written or switched.
#[derive(Debug)]
pub enum Refusal<E> {
    /// The volume's own error (a read or write, a full volume, damage).
    Volume(fatwrite::Error<E>),
    /// A file of the release is missing or not what its list says.
    File {
        path: Named,
        why: &'static str,
    },
    /// The release's list of other files does not verify.
    Others(manifest::ManifestError),
    /// No loader directory of gala's on the volume (or the running
    /// release's files are not in a release directory: a disk installed
    /// before them).
    NoLoader,
    /// A loader directory whose new loader the release does not carry
    /// (the path of what is missing).
    NoNewLoader(Named),
    /// A loader directory that cannot be switched in one write: the
    /// sector of its entry has no free slot for its new one.
    NotOneSector(Named),
    NoMemory,
}

/// A refusal's path, boxed: a `Path` is a 320-byte buffer, and every
/// `Result` carrying a refusal would be that large.
pub type Named = Box<Path>;

/// The refusal `f` makes of a copy of `p` (out of memory: `NoMemory`).
fn named<E>(p: &Path, f: impl FnOnce(Named) -> Refusal<E>) -> Refusal<E> {
    match crate::mm::heap::try_box(*p) {
        Ok(b) => f(b),
        Err(_) => Refusal::NoMemory,
    }
}

/// `named` for a file of the release that is not what its list says.
fn file<E>(p: &Path, why: &'static str) -> Refusal<E> {
    named(p, |path| Refusal::File { path, why })
}

impl<E> From<fatwrite::Error<E>> for Refusal<E> {
    fn from(e: fatwrite::Error<E>) -> Self {
        Refusal::Volume(e)
    }
}

impl<E: fmt::Debug> fmt::Display for Refusal<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Volume(e) => write!(f, "{e}"),
            Refusal::File { path, why } => write!(f, "{path}: {why}"),
            Refusal::Others(e) => write!(f, "its list of other files is refused: {e}"),
            Refusal::NoLoader => f.write_str(
                "the boot volume has no loader directory of gala's that names a release \
                 directory (a disk installed before release directories)",
            ),
            Refusal::NoNewLoader(p) => write!(f, "the release carries no {p}"),
            Refusal::NotOneSector(p) => write!(
                f,
                "{p} cannot be switched in one write (its directory's sector has no free slot)"
            ),
            Refusal::NoMemory => f.write_str("out of memory"),
        }
    }
}

/// The releases that have a directory on the volume (`/gala/<n>`), in
/// ascending order.
pub fn releases<I: Io>(w: &Writer, io: &mut I) -> Result<Vec<u64>, Refusal<I::Error>> {
    let mut out: Vec<u64> = Vec::new();
    let Some(dir) = w.resolve(io, RELEASES)? else { return Ok(out) };
    if !dir.dir {
        return Ok(out);
    }
    let mut failed = false;
    w.dir_names(io, dir.first, |name| {
        let mut n = 0u64;
        let digits = !name.is_empty()
            && name.iter().all(|&u| {
                let d = u.wrapping_sub(u16::from(b'0'));
                n = n.saturating_mul(10).saturating_add(u64::from(d));
                d < 10
            });
        if digits {
            failed |= out.try_push(n).is_err();
        }
    })?;
    if failed {
        return Err(Refusal::NoMemory);
    }
    out.sort_unstable();
    Ok(out)
}

/// Whether the file at `path` is there, `size` bytes hashing to `sha`.
fn holds<I: Io>(
    w: &Writer,
    io: &mut I,
    path: &str,
    size: u64,
    sha: &[u8; 32],
) -> Result<Result<(), &'static str>, Refusal<I::Error>> {
    let Some(node) = w.resolve(io, path)? else { return Ok(Err("not there")) };
    if node.dir {
        return Ok(Err("a directory, not a file"));
    }
    if u64::from(node.size) != size {
        return Ok(Err("not the size its list gives"));
    }
    let bytes = w.read_file(io, node)?;
    Ok(if sha256::digest(&bytes) == *sha { Ok(()) } else { Err("not the bytes its list hashes") })
}

/// What `write_file` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    Written,
    /// There already with these bytes (an interrupted install's).
    Kept,
}

/// Writes file `tree` of the release's tree (`boot/kernel`, `EFI/BOOT/
/// BOOTX64.EFI`) as `/gala/<release>/<tree>`, its directories made; one
/// already there with these bytes is kept. The caller has checked `data`
/// against the release's lists.
pub fn write_file<I: Io>(
    w: &mut Writer,
    io: &mut I,
    release: u64,
    tree: &str,
    data: &[u8],
    stamp: Stamp,
) -> Result<Written, Refusal<I::Error>> {
    let path = Path::in_release(release, tree).ok_or(Refusal::Volume(fatwrite::Error::Name))?;
    if holds(w, io, path.as_str(), data.len() as u64, &sha256::digest(data))?.is_ok() {
        return Ok(Written::Kept);
    }
    let (dir, name) = path.as_str().rsplit_once('/').ok_or(Refusal::NoMemory)?;
    let at = w.directories(io, dir, stamp)?;
    w.put(io, at, name, data, stamp)?;
    Ok(Written::Written)
}

/// What `check_release` found: the files of each list, all checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checked {
    pub files: usize,
    pub others: usize,
    pub bytes: u64,
}

/// Reads back every file of release `m` (its verified manifest, whose
/// bytes are `m_bytes`) from `/gala/<release>/`: each the size and
/// SHA-256 its entry gives; the page lists (`manifest::PAGES_PATH`) each
/// its entry's; the manifest's file the same bytes; the list of other
/// files (`manifest::OTHERS_PATH`) verified with `key`, of the same
/// release, and every file it lists.
pub fn check_release<I: Io>(
    w: &Writer,
    io: &mut I,
    m: &Manifest<'_>,
    m_bytes: &[u8],
    key: &[u8; 32],
) -> Result<Checked, Refusal<I::Error>> {
    let release = m.release;
    let at = |tree: &str| Path::in_release(release, tree).ok_or(Refusal::NoMemory);
    let mut checked = Checked { files: 0, others: 0, bytes: 0 };
    for e in m.entries() {
        let p = at(e.path)?;
        holds(w, io, p.as_str(), e.size, &e.sha256)?.map_err(|why| file(&p, why))?;
        checked.files += 1;
        checked.bytes += e.size;
    }
    let read = |io: &mut I, p: &Path| -> Result<Vec<u8>, Refusal<I::Error>> {
        match w.resolve(io, p.as_str())? {
            Some(node) if !node.dir => Ok(w.read_file(io, node)?),
            _ => Err(file(p, "not there")),
        }
    };
    let mp = at(manifest::MANIFEST_PATH)?;
    if read(io, &mp)? != m_bytes {
        return Err(file(&mp, "not the release's signed manifest"));
    }
    if m.page_lists().is_some() {
        let pp = at(manifest::PAGES_PATH)?;
        let lists = read(io, &pp)?;
        let mut bad = false;
        match pages::check(m, &lists, |_, _| bad = true) {
            Ok(n) if !bad && n == m.len() => {}
            _ => return Err(file(&pp, "not the manifest's page lists")),
        }
    }
    let op = at(manifest::OTHERS_PATH)?;
    let others_bytes = read(io, &op)?;
    let others = manifest::verify_others(&others_bytes, key).map_err(Refusal::Others)?;
    if others.release != release {
        return Err(file(&op, "the list of another release"));
    }
    for e in others.entries() {
        let p = at(e.path)?;
        holds(w, io, p.as_str(), e.size, &e.sha256)?.map_err(|why| file(&p, why))?;
        checked.others += 1;
        checked.bytes += e.size;
    }
    Ok(checked)
}

/// A loader directory of gala's found on the volume.
#[derive(Debug, Clone, Copy)]
pub struct Loader {
    pub parent: &'static str,
    pub name: &'static str,
    pub kind: Kind,
    /// The UEFI loader's file name (Kind::Uefi).
    pub efi: Option<&'static str>,
}

impl Loader {
    /// `<parent>/<name>`.
    pub fn path(&self) -> Path {
        let mut p = Path::new();
        p.push("/");
        p.push(self.parent);
        p.push("/");
        p.push(self.name);
        p
    }

    /// The name its new loader is written under, beside it: its name in
    /// upper case and `.NXT` (an 8.3 name, one directory slot).
    pub fn staging(&self) -> Path {
        let mut p = Path::new();
        for c in self.name.chars().take(8) {
            let mut b = [0u8; 4];
            p.push(c.to_ascii_uppercase().encode_utf8(&mut b));
        }
        p.push(".NXT");
        p
    }

    /// Its files and where a release's tree has each: (name in the
    /// loader directory, path in the tree).
    fn files(&self) -> [(&'static str, &'static str); 2] {
        match (self.kind, self.efi) {
            (Kind::Uefi, Some("BOOTAA64.EFI")) => [
                ("BOOTAA64.EFI", "EFI/BOOT/BOOTAA64.EFI"),
                (CONFIG, "boot/limine/disk/limine.conf"),
            ],
            (Kind::Uefi, _) => {
                [("BOOTX64.EFI", "EFI/BOOT/BOOTX64.EFI"), (CONFIG, "boot/limine/disk/limine.conf")]
            }
            (Kind::Bios, _) => [
                (BIOS_STAGE, "boot/limine/disk/limine-bios.sys"),
                (CONFIG, "boot/limine/disk/limine.conf"),
            ],
        }
    }
}

/// gala's loader directories on the volume: those of LOADER_DIRS that
/// hold a config and their loader.
pub fn loaders<I: Io>(w: &Writer, io: &mut I) -> Result<Vec<Loader>, Refusal<I::Error>> {
    let mut out: Vec<Loader> = Vec::new();
    for (parent, name, kind) in LOADER_DIRS {
        let mut p = Path::new();
        p.push(parent);
        p.push("/");
        p.push(name);
        let Some(dir) = w.resolve(io, p.as_str())? else { continue };
        if !dir.dir || w.lookup(io, dir.first, CONFIG)?.is_none() {
            continue;
        }
        let efi = match kind {
            Kind::Uefi => {
                let mut found = None;
                for e in EFI_NAMES {
                    if w.lookup(io, dir.first, e)?.is_some_and(|n| !n.dir) {
                        found = Some(e);
                        break;
                    }
                }
                if found.is_none() {
                    continue;
                }
                found
            }
            Kind::Bios => {
                if w.lookup(io, dir.first, BIOS_STAGE)?.is_none_or(|n| n.dir) {
                    continue;
                }
                None
            }
        };
        out.try_push(Loader { parent, name, kind, efi }).map_err(|_| Refusal::NoMemory)?;
    }
    Ok(out)
}

/// The release the config in loader directory `l` boots: the `<n>` of
/// the first `boot():/gala/<n>/` it names (None: none, a config of the
/// layout before release directories).
pub fn booted_by<I: Io>(
    w: &Writer,
    io: &mut I,
    l: &Loader,
) -> Result<Option<u64>, Refusal<I::Error>> {
    let mut p = l.path();
    p.push("/");
    p.push(CONFIG);
    let Some(node) = w.resolve(io, p.as_str())? else { return Ok(None) };
    let bytes = w.read_file(io, node)?;
    Ok(release_named(&bytes))
}

/// The `<n>` of the first `:/gala/<n>/` in a config's text.
pub fn release_named(config: &[u8]) -> Option<u64> {
    let marker = b":/gala/";
    let at = config.windows(marker.len()).position(|w| w == marker)? + marker.len();
    let digits = config[at..].iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || config.get(at + digits) != Some(&b'/') {
        return None;
    }
    core::str::from_utf8(&config[at..at + digits]).ok()?.parse().ok()
}

/// Writes beside each loader directory the new one for `release` (its
/// loader and config read from `/gala/<release>/`), an old `.NXT` left by
/// an interrupted switch removed first. Nothing the firmware reads
/// changes. Refused, with nothing written, when a loader directory's new
/// loader is not in the release or its entry's sector has no free slot.
pub fn prepare<I: Io>(
    w: &mut Writer,
    io: &mut I,
    release: u64,
    loaders: &[Loader],
    stamp: Stamp,
) -> Result<(), Refusal<I::Error>> {
    // Every source there before anything is written.
    for l in loaders {
        for (_, tree) in l.files() {
            let p = Path::in_release(release, tree).ok_or(Refusal::NoMemory)?;
            if w.resolve(io, p.as_str())?.is_none_or(|n| n.dir) {
                return Err(named(&p, Refusal::NoNewLoader));
            }
        }
    }
    for l in loaders {
        let parent = w
            .resolve(io, l.parent)?
            .filter(|n| n.dir)
            .ok_or(Refusal::Volume(fatwrite::Error::Volume("a loader's directory went away")))?;
        let staging = l.staging();
        w.remove(io, parent.first, staging.as_str())?;
        let dir = match w.directory_beside(io, parent.first, staging.as_str(), l.name, stamp) {
            Err(fatwrite::Error::NotOneSector) => {
                return Err(named(&l.path(), Refusal::NotOneSector));
            }
            r => r?,
        };
        for (name, tree) in l.files() {
            let p = Path::in_release(release, tree).ok_or(Refusal::NoMemory)?;
            let node = w.resolve(io, p.as_str())?.ok_or_else(|| named(&p, Refusal::NoNewLoader))?;
            let bytes = w.read_file(io, node)?;
            w.put(io, dir, name, &bytes, stamp)?;
        }
    }
    Ok(())
}

/// Exchanges each loader directory with the new one `prepare` wrote
/// beside it: one sector's write each. `cut` is called after the first
/// (Step::Switched).
pub fn switch<I: Io>(
    w: &mut Writer,
    io: &mut I,
    loaders: &[Loader],
    cut: &mut dyn FnMut(Step),
) -> Result<(), Refusal<I::Error>> {
    for (i, l) in loaders.iter().enumerate() {
        let parent = w
            .resolve(io, l.parent)?
            .filter(|n| n.dir)
            .ok_or(Refusal::Volume(fatwrite::Error::Volume("a loader's directory went away")))?;
        match w.swap(io, parent.first, l.name, l.staging().as_str()) {
            Err(fatwrite::Error::NotOneSector) => {
                return Err(named(&l.path(), Refusal::NotOneSector));
            }
            r => r?,
        }
        if i == 0 {
            cut(Step::Switched);
        }
    }
    Ok(())
}

/// What `clean` removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cleaned {
    /// Old loader directories (`.NXT`).
    pub loaders: usize,
    /// Release directories.
    pub releases: usize,
}

/// Removes what no boot needs: the `.NXT` directories beside the loader
/// directories (an old loader after a switch, or a new one a switch never
/// took), and every release directory but those in `keep`. `cut` is
/// called once half of what goes has gone (Step::HalfRemoved).
pub fn clean<I: Io>(
    w: &mut Writer,
    io: &mut I,
    keep: &[u64],
    cut: &mut dyn FnMut(Step),
) -> Result<Cleaned, Refusal<I::Error>> {
    // What goes, found before anything is removed: (directory, name, a
    // release's).
    let mut gone: Vec<(u32, Path, bool)> = Vec::new();
    for (parent, name, kind) in LOADER_DIRS {
        let staging = Loader { parent, name, kind, efi: None }.staging();
        if let Some(p) = w.resolve(io, parent)?.filter(|n| n.dir)
            && w.lookup(io, p.first, staging.as_str())?.is_some()
            && !gone.iter().any(|(d, n, _)| *d == p.first && n.as_str() == staging.as_str())
        {
            gone.try_push((p.first, staging, false)).map_err(|_| Refusal::NoMemory)?;
        }
    }
    if let Some(root) = w.resolve(io, RELEASES)?.filter(|n| n.dir) {
        for r in releases(w, io)? {
            if !keep.contains(&r) {
                let mut name = Path::new();
                name.number(r);
                gone.try_push((root.first, name, true)).map_err(|_| Refusal::NoMemory)?;
            }
        }
    }
    let half = gone.len().div_ceil(2);
    let mut done = Cleaned::default();
    for (i, (dir, name, release)) in gone.iter().enumerate() {
        if w.remove(io, *dir, name.as_str())? {
            if *release {
                done.releases += 1;
            } else {
                done.loaders += 1;
            }
        }
        if i + 1 == half && gone.len() > 1 {
            cut(Step::HalfRemoved);
        }
    }
    Ok(done)
}

/// Bytes the release's files take on a volume of `cluster` bytes a
/// cluster (each file rounded up to whole clusters), for the check that
/// the volume has room before anything is written.
pub fn clusters_for(sizes: impl Iterator<Item = u64>, cluster: u64) -> u64 {
    sizes.map(|s| s.div_ceil(cluster.max(1))).sum()
}

#[cfg(test)]
mod tests;
