//! The writer against volumes the installer's FAT32 writer makes
//! (`setup::fat32::write`), read back with the kernel's own reader
//! (`fs::fat32`) and, where the host has dosfstools and mtools, checked
//! by fsck.fat and read by mtools; and cut short after every write.

use super::*;
use crate::fs::fat32::Fat32;
use setup::fat32::{Volume, write};
use std::string::String;
use std::vec;

const SECTORS: u64 = 70_000;
const STAMP: Stamp = Stamp { date: (46 << 9) | (12 << 5) | 24, time: (10 << 11) | (30 << 5) };

struct Image(Vec<u8>);

impl Io for Image {
    type Error = ();
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), ()> {
        let at = sector as usize * SECTOR;
        buf.copy_from_slice(self.0.get(at..at + buf.len()).ok_or(())?);
        Ok(())
    }
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), ()> {
        let at = sector as usize * SECTOR;
        self.0.get_mut(at..at + data.len()).ok_or(())?.copy_from_slice(data);
        Ok(())
    }
}

/// An image whose writes stop after `left` of them (a machine that
/// stopped there): the rest fail and change nothing.
struct Cut {
    image: Image,
    left: usize,
    writes: usize,
}

impl Io for Cut {
    type Error = ();
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.image.read(sector, buf)
    }
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), ()> {
        self.writes += 1;
        if self.left == 0 {
            return Err(());
        }
        self.left -= 1;
        self.image.write(sector, data)
    }
}

fn volume(files: &[(&str, &[u8])]) -> Image {
    let mut img = vec![0u8; SECTORS as usize * SECTOR];
    let v = Volume { sectors: SECTORS, hidden: 2048, id: 0x1234_5678, label: *b"GALA REPORT" };
    write(&v, files, |s, b: &[u8]| -> Result<(), ()> {
        let at = s as usize * SECTOR;
        img[at..at + b.len()].copy_from_slice(b);
        Ok(())
    })
    .unwrap();
    Image(img)
}

/// The file at `path` as the kernel's reader reads it (None: not there).
fn read(img: &[u8], path: &str) -> Option<Vec<u8>> {
    let mut fs = Fat32::mount(
        |s: u64, buf: &mut [u8]| -> Result<(), ()> {
            let at = s as usize * SECTOR;
            buf.copy_from_slice(img.get(at..at + buf.len()).ok_or(())?);
            Ok(())
        },
        SECTORS,
    )
    .unwrap();
    let e = match fs.open(path) {
        Ok(e) => e,
        Err(crate::fs::fat32::Error::NotFound) => return None,
        Err(e) => panic!("{path}: {e:?}"),
    };
    let mut out = vec![];
    fs.stream(&e, |b| out.extend_from_slice(b)).unwrap();
    Some(out)
}

fn names(w: &Writer, img: &mut Image, dir: u32) -> Vec<String> {
    let mut out = vec![];
    w.names(img, dir, |u| out.push(String::from_utf16_lossy(u))).unwrap();
    out
}

fn report(n: usize, seed: u32) -> Vec<u8> {
    (0..n as u32).map(|i| (i.wrapping_mul(31) ^ seed) as u8).collect()
}

#[test]
fn a_directory_and_a_file_with_long_names_are_made_and_read_back() {
    let mut img = volume(&[("README.TXT", b"read me")]);
    let mut w = Writer::open(&mut img, SECTORS).unwrap();
    let free = w.free();
    let dir = w.directory(&mut img, "GALA-REPORT", STAMP).unwrap();
    // Asked again, the same directory.
    assert_eq!(w.directory(&mut img, "gala-report", STAMP).unwrap(), dir);
    let data = report(5000, 1);
    w.put(&mut img, dir, "report-1.txt", &data, STAMP).unwrap();
    assert_eq!(read(&img.0, "GALA-REPORT/report-1.txt").unwrap(), data);
    // Its short names are Windows' kind.
    assert_eq!(read(&img.0, "GALA-R~1/REPORT~1.TXT").unwrap(), data);
    assert_eq!(read(&img.0, "README.TXT").unwrap(), b"read me");
    // A cluster for the directory, ten for the file.
    assert_eq!(free - w.free(), 1 + 10);
    // Opened again, the volume says the same.
    let w = Writer::open(&mut img, SECTORS).unwrap();
    assert_eq!(names(&w, &mut img, dir), ["report-1.txt"]);
    // FSInfo's counts are unknown, which is never wrong.
    assert_eq!(u32_at(&img.0, SECTOR + 488), u32::MAX);
    // The FAT's two copies agree.
    let g = w.geometry();
    let fat = g.fat_sectors as usize * SECTOR;
    let at = g.reserved as usize * SECTOR;
    assert!(img.0[at..at + fat] == img.0[at + fat..at + 2 * fat]);
}

#[test]
fn a_file_put_again_is_replaced_and_its_old_clusters_freed() {
    let mut img = volume(&[]);
    let mut w = Writer::open(&mut img, SECTORS).unwrap();
    let dir = w.directory(&mut img, "GALA-REPORT", STAMP).unwrap();
    let free = w.free();
    for (n, len) in [3000usize, 70_000, 10, 0, 513].into_iter().enumerate() {
        let data = report(len, n as u32);
        w.put(&mut img, dir, "report-7.txt", &data, STAMP).unwrap();
        assert_eq!(read(&img.0, "GALA-REPORT/report-7.txt").unwrap(), data, "size {len}");
        // Only the clusters of the file as it is now are taken.
        assert_eq!(free - w.free(), len.div_ceil(SECTOR) as u32, "size {len}");
    }
    assert_eq!(names(&w, &mut img, dir), ["report-7.txt"]);
}

#[test]
fn a_full_directory_grows_by_a_cluster_and_short_names_stay_unique() {
    let mut img = volume(&[]);
    let mut w = Writer::open(&mut img, SECTORS).unwrap();
    let dir = w.directory(&mut img, "GALA-REPORT", STAMP).unwrap();
    // 16 slots a cluster: "." and "..", then two slots a report.
    for n in 1..=30 {
        let name = std::format!("report-{n}.txt");
        w.put(&mut img, dir, &name, name.as_bytes(), STAMP).unwrap();
    }
    for n in 1..=30 {
        let name = std::format!("report-{n}.txt");
        let got = read(&img.0, &std::format!("GALA-REPORT/{name}")).unwrap();
        assert_eq!(got, name.as_bytes());
        // Windows' kind of short name, its base cut to make room for the
        // tail: REPORT~9, then REPOR~10.
        let short =
            if n < 10 { std::format!("REPORT~{n}.TXT") } else { std::format!("REPOR~{n}.TXT") };
        assert_eq!(read(&img.0, &std::format!("GALA-REPORT/{short}")).unwrap(), got);
    }
    let listed = names(&w, &mut img, dir);
    assert_eq!(listed.len(), 30);
    assert_eq!(listed[29], "report-30.txt");
}

#[test]
fn a_full_volume_is_refused_with_nothing_written() {
    let mut img = volume(&[]);
    let mut w = Writer::open(&mut img, SECTORS).unwrap();
    let before = img.0.clone();
    let huge = vec![0u8; (w.free() as usize + 1) * SECTOR];
    match w.put(&mut img, w.geometry().root, "huge.bin", &huge, STAMP) {
        Err(Error::Full { free, need }) => assert_eq!(need, free + 1),
        other => panic!("{other:?}"),
    }
    assert!(img.0 == before);
    for bad in ["", "a/b", "a:b", "..", "x\u{1}"] {
        assert_eq!(
            w.put(&mut img, w.geometry().root, bad, b"x", STAMP),
            Err(Error::Name),
            "{bad:?}"
        );
    }
    // A file where a directory is asked for, and the other way round.
    let root = w.geometry().root;
    w.put(&mut img, root, "FILE.TXT", b"x", STAMP).unwrap();
    assert_eq!(w.directory(&mut img, "file.txt", STAMP), Err(Error::Name));
    w.directory(&mut img, "DIR", STAMP).unwrap();
    assert_eq!(w.put(&mut img, root, "dir", b"x", STAMP), Err(Error::Name));
}

/// The number of writes `op` makes on a copy of `img`.
fn writes(img: &Image, op: &dyn Fn(&mut Cut)) -> usize {
    let mut cut = Cut { image: Image(img.0.clone()), left: usize::MAX, writes: 0 };
    op(&mut cut);
    cut.writes
}

#[test]
fn a_write_cut_short_anywhere_leaves_the_old_file_or_the_new_one() {
    // The first report of a boot: the directory there, the file new.
    let mut img = volume(&[]);
    let mut w = Writer::open(&mut img, SECTORS).unwrap();
    let dir = w.directory(&mut img, "GALA-REPORT", STAMP).unwrap();
    // Seven reports already: the directory's cluster is full, one is added.
    for n in 1..=7 {
        w.put(&mut img, dir, &std::format!("report-{n}.txt"), b"older", STAMP).unwrap();
    }
    let first = report(20_000, 1);
    let create = |io: &mut Cut| {
        let mut w = Writer::open(io, SECTORS).unwrap();
        let _ = w.put(io, dir, "report-8.txt", &first, STAMP);
    };
    let total = writes(&img, &create);
    assert!(total > 4, "{total} writes");
    for left in 0..=total {
        let mut cut = Cut { image: Image(img.0.clone()), left, writes: 0 };
        create(&mut cut);
        match read(&cut.image.0, "GALA-REPORT/report-8.txt") {
            None => assert!(left < total, "the whole write left no file"),
            Some(got) => assert_eq!(got, first, "after {left} of {total} writes"),
        }
        // What was there before is untouched.
        assert_eq!(read(&cut.image.0, "GALA-REPORT/report-7.txt").unwrap(), b"older");
    }

    // A later stage of the same boot: the file replaced, larger.
    let mut w = Writer::open(&mut img, SECTORS).unwrap();
    w.put(&mut img, dir, "report-8.txt", &first, STAMP).unwrap();
    let second = report(45_000, 2);
    let replace = |io: &mut Cut| {
        let mut w = Writer::open(io, SECTORS).unwrap();
        let _ = w.put(io, dir, "report-8.txt", &second, STAMP);
    };
    let total = writes(&img, &replace);
    for left in 0..=total {
        let mut cut = Cut { image: Image(img.0.clone()), left, writes: 0 };
        replace(&mut cut);
        let got = read(&cut.image.0, "GALA-REPORT/report-8.txt").unwrap();
        assert!(
            got == first || got == second,
            "after {left} of {total} writes: {} bytes",
            got.len()
        );
        if left == total {
            assert_eq!(got, second);
            // And every cluster the old file had is free again.
            let mut v = Image(cut.image.0.clone());
            let after = Writer::open(&mut v, SECTORS).unwrap();
            let mut ref_img = Image(img.0.clone());
            let before = Writer::open(&mut ref_img, SECTORS).unwrap();
            let diff = 45_000usize.div_ceil(SECTOR) - 20_000usize.div_ceil(SECTOR);
            assert_eq!(before.free() - after.free(), diff as u32);
        }
    }
}

#[test]
fn a_volume_mkfs_made_takes_reports_fsck_and_mtools_agree() {
    let has = |p: &str| std::process::Command::new(p).arg("--help").output().is_ok();
    if !has("mkfs.fat") || !has("fsck.fat") || !has("mtype") {
        return;
    }
    let dir = std::env::temp_dir().join(std::format!("kernel-fatwrite-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("report.img");
    std::fs::write(&path, vec![0u8; 40 << 20]).unwrap();
    let ok = std::process::Command::new("mkfs.fat")
        .args(["-F", "32", "-n", "GALA REPORT"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(ok.status.success());
    let mut img = Image(std::fs::read(&path).unwrap());
    let sectors = (img.0.len() / SECTOR) as u64;
    let mut w = Writer::open(&mut img, sectors).unwrap();
    let d = w.directory(&mut img, "GALA-REPORT", STAMP).unwrap();
    for n in 1..=20 {
        let data = report(1000 * n, n as u32);
        let name = std::format!("report-{n}.txt");
        w.put(&mut img, d, &name, &data, STAMP).unwrap();
        // Each a second time, as a later stage writes it.
        w.put(&mut img, d, &name, &report(1500 * n, n as u32), STAMP).unwrap();
    }
    std::fs::write(&path, &img.0).unwrap();
    let fsck = std::process::Command::new("fsck.fat").arg("-n").arg(&path).output().unwrap();
    assert!(
        fsck.status.success(),
        "{}{}",
        String::from_utf8_lossy(&fsck.stdout),
        String::from_utf8_lossy(&fsck.stderr)
    );
    for n in [1usize, 13, 20] {
        let out = std::process::Command::new("mtype")
            .arg("-i")
            .arg(&path)
            .arg(std::format!("::/GALA-REPORT/report-{n}.txt"))
            .output()
            .unwrap();
        assert!(out.status.success(), "report-{n}");
        assert_eq!(out.stdout, report(1500 * n, n as u32), "report-{n}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// fsck.fat's verdict on the image (None: the host has no dosfstools).
pub(crate) fn fsck(img: &[u8], tag: &str) -> Option<std::string::String> {
    let has = std::process::Command::new("fsck.fat").arg("--help").output().is_ok();
    if !has {
        return None;
    }
    let dir = std::env::temp_dir().join(std::format!("kernel-fsck-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("v.img");
    std::fs::write(&path, img).unwrap();
    let out = std::process::Command::new("fsck.fat").arg("-n").arg(&path).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    // What the installer's volumes always draw (no label entry, FSInfo's
    // counts unknown, which is never wrong) is not damage.
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let benign = |l: &str| {
        l.starts_with("fsck.fat")
            || l.starts_with("Label in boot sector")
            || l.trim_start().starts_with("Auto-removing label")
            || l.starts_with("Free cluster summary uninitialized")
            || l.starts_with("Leaving filesystem unchanged")
            || l.contains(" files, ")
            || l.trim().is_empty()
    };
    Some(if text.lines().all(benign) { String::new() } else { text })
}

#[test]
fn nested_directories_are_made_and_a_tree_is_removed_with_its_clusters() {
    let mut img = volume(&[("EFI/BOOT/BOOTX64.EFI", b"efi")]);
    let mut w = Writer::open(&mut img, SECTORS).unwrap();
    let free = w.free();
    let d = w.directories(&mut img, "gala/4/boot/x86", STAMP).unwrap();
    w.put(&mut img, d, "kernel32.dll", &report(9000, 3), STAMP).unwrap();
    let b = w.directories(&mut img, "/gala/4/boot", STAMP).unwrap();
    w.put(&mut img, b, "kernel", &report(3000, 4), STAMP).unwrap();
    assert_eq!(read(&img.0, "gala/4/boot/x86/kernel32.dll").unwrap(), report(9000, 3));
    assert_eq!(read(&img.0, "gala/4/boot/kernel").unwrap(), report(3000, 4));
    // A directory below the root names its parent in "..".
    let n = w.resolve(&mut img, "gala/4/boot").unwrap().unwrap();
    assert!(n.dir && n.first == b);
    assert_eq!(w.resolve(&mut img, "gala/5").unwrap(), None);
    assert_eq!(w.resolve(&mut img, "gala/4/boot/kernel/x").unwrap(), None);
    let mut dirs = vec![];
    let g = w.resolve(&mut img, "gala").unwrap().unwrap();
    w.dir_names(&mut img, g.first, |u| dirs.push(String::from_utf16_lossy(u))).unwrap();
    assert_eq!(dirs, ["4"]);
    if let Some(bad) = fsck(&img.0, "nested") {
        assert!(bad.is_empty(), "{bad}");
    }
    // Removed whole: every cluster it took free again.
    assert!(w.remove(&mut img, g.first, "4").unwrap());
    assert!(!w.remove(&mut img, g.first, "4").unwrap());
    assert_eq!(read(&img.0, "gala/4/boot/kernel"), None);
    assert_eq!(free - w.free(), 1, "only gala's own cluster is left");
    let again = Writer::open(&mut img, SECTORS).unwrap();
    assert_eq!(again.free(), w.free());
    assert_eq!(read(&img.0, "EFI/BOOT/BOOTX64.EFI").unwrap(), b"efi");
    if let Some(bad) = fsck(&img.0, "removed") {
        assert!(bad.is_empty(), "{bad}");
    }
}

#[test]
fn two_entries_of_one_sector_are_swapped_in_one_write_cut_anywhere() {
    let mut img =
        volume(&[("EFI/BOOT/BOOTX64.EFI", b"old loader"), ("EFI/BOOT/limine.conf", b"old")]);
    let mut w = Writer::open(&mut img, SECTORS).unwrap();
    let efi = w.resolve(&mut img, "EFI").unwrap().unwrap().first;
    let next = w.directory_beside(&mut img, efi, "BOOT.NXT", "BOOT", STAMP).unwrap();
    w.put(&mut img, next, "BOOTX64.EFI", b"new loader", STAMP).unwrap();
    w.put(&mut img, next, "limine.conf", b"new", STAMP).unwrap();
    // Asked for a name that is there, or beside one that is not.
    assert_eq!(w.directory_beside(&mut img, efi, "BOOT.NXT", "BOOT", STAMP), Err(Error::Name));
    assert_eq!(w.directory_beside(&mut img, efi, "X.NXT", "NONE", STAMP), Err(Error::Name));
    let swap = |io: &mut Cut| {
        let mut w = Writer::open(io, SECTORS).unwrap();
        let _ = w.swap(io, efi, "BOOT", "BOOT.NXT");
    };
    let total = writes(&img, &swap);
    assert_eq!(total, 1, "a swap is one write");
    for left in 0..=total {
        let mut cut = Cut { image: Image(img.0.clone()), left, writes: 0 };
        swap(&mut cut);
        let (loader, conf) = (
            read(&cut.image.0, "EFI/BOOT/BOOTX64.EFI").unwrap(),
            read(&cut.image.0, "EFI/BOOT/limine.conf").unwrap(),
        );
        let (old_l, old_c) = (
            read(&cut.image.0, "EFI/BOOT.NXT/BOOTX64.EFI").unwrap(),
            read(&cut.image.0, "EFI/BOOT.NXT/limine.conf").unwrap(),
        );
        if left == 0 {
            assert_eq!((loader.as_slice(), conf.as_slice()), (&b"old loader"[..], &b"old"[..]));
        } else {
            assert_eq!((loader.as_slice(), conf.as_slice()), (&b"new loader"[..], &b"new"[..]));
            assert_eq!((old_l.as_slice(), old_c.as_slice()), (&b"old loader"[..], &b"old"[..]));
        }
    }
    w.swap(&mut img, efi, "BOOT", "BOOT.NXT").unwrap();
    if let Some(bad) = fsck(&img.0, "swapped") {
        assert!(bad.is_empty(), "{bad}");
    }
    assert!(w.remove(&mut img, efi, "BOOT.NXT").unwrap());
    assert_eq!(read(&img.0, "EFI/BOOT/limine.conf").unwrap(), b"new");
}

#[test]
fn an_entry_whose_sector_is_full_cannot_get_a_neighbour() {
    let mut img = volume(&[]);
    let mut w = Writer::open(&mut img, SECTORS).unwrap();
    let root = w.root();
    let d = w.directory_in(&mut img, root, "DIR", STAMP).unwrap();
    // "." and "..", then 14 one-slot entries: the first sector is full,
    // TARGET in it.
    w.directory_in(&mut img, d, "TARGET", STAMP).unwrap();
    for n in 0..13 {
        w.put(&mut img, d, &std::format!("F{n}"), b"x", STAMP).unwrap();
    }
    let before = img.0.clone();
    assert_eq!(
        w.directory_beside(&mut img, d, "TARGET.NXT", "TARGET", STAMP),
        Err(Error::NotOneSector)
    );
    assert!(img.0 == before, "nothing is written");
    // One freed in that sector: its slot is taken.
    assert!(w.remove(&mut img, d, "F5").unwrap());
    w.directory_beside(&mut img, d, "TARGET.NXT", "TARGET", STAMP).unwrap();
    w.swap(&mut img, d, "TARGET", "TARGET.NXT").unwrap();
    // Not in one sector: refused.
    for n in 13..40 {
        w.put(&mut img, d, &std::format!("F{n}"), b"x", STAMP).unwrap();
    }
    assert_eq!(w.swap(&mut img, d, "TARGET", "F39"), Err(Error::NotOneSector));
    if let Some(bad) = fsck(&img.0, "full") {
        assert!(bad.is_empty(), "{bad}");
    }
}
