//! Releases on volumes the installer's writer makes (`setup::fat32::
//! write`): written beside the one that runs, checked, switched, the old
//! one removed; every switch cut short after each write boots one
//! release whole.

use super::*;
use crate::fs::fat32::Fat32;
use crate::trust::manifest::{Entry, Header, encode, encode_flagged, encoded_len, key_id};
use ed25519_compact::{KeyPair, Seed};
use setup::fat32::{Volume, write};
use std::string::String;
use std::vec;

const SECTORS: u64 = 80_000;
const SECTOR: usize = 512;
const STAMP: Stamp = Stamp { date: (46 << 9) | (12 << 5) | 24, time: 0 };

#[derive(Clone)]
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

/// An image whose writes stop after `left` of them.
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

fn key() -> KeyPair {
    KeyPair::from_seed(Seed::new([9; 32]))
}

fn bytes(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(17) ^ seed).collect()
}

fn list(data: &[u8]) -> Vec<u8> {
    let mut l = vec![];
    for page in data.chunks(manifest::PAGE as usize) {
        l.extend_from_slice(&sha256::digest(page));
    }
    l
}

/// A release's tree, sealed as xtask seals one: its files (tree path,
/// bytes) and its manifest's bytes.
struct Tree {
    release: u64,
    files: Vec<(String, Vec<u8>)>,
    manifest: Vec<u8>,
}

fn tree(release: u64, pair: &KeyPair) -> Tree {
    let r = release as u8;
    let boot = [
        ("boot/kernel".to_string(), bytes(9000, r)),
        ("boot/kernel32.dll".to_string(), bytes(20_000, r ^ 0x40)),
        ("boot/x86/ntdll.dll".to_string(), bytes(5000, r ^ 0x80)),
    ];
    let mut entries = vec![];
    let mut pages = vec![];
    let paths: Vec<String> = boot.iter().map(|(p, _)| std::format!("/{p}")).collect();
    for ((_, data), path) in boot.iter().zip(&paths) {
        let l = list(data);
        entries.push(Entry {
            path,
            size: data.len() as u64,
            sha256: sha256::digest(data),
            pages_sha256: Some(sha256::digest(&l)),
        });
        pages.extend_from_slice(&l);
    }
    let header = Header { release, floor: release, key_id: key_id(&pair.pk) };
    let mut m = vec![0u8; encoded_len(&entries)];
    encode(&mut m, &header, &entries, |b| *pair.sk.sign(b, None)).unwrap();
    let conf =
        std::format!("timeout: 0\n/gala-os\n    path: boot():/gala/{release}/boot/kernel#00\n");
    let others = [
        ("EFI/BOOT/BOOTX64.EFI".to_string(), std::format!("efi of {release}").into_bytes()),
        ("boot/limine/disk/limine.conf".to_string(), conf.into_bytes()),
        (
            "boot/limine/disk/limine-bios.sys".to_string(),
            std::format!("bios {release}").into_bytes(),
        ),
    ];
    let opaths: Vec<String> = others.iter().map(|(p, _)| std::format!("/{p}")).collect();
    let oentries: Vec<Entry> = others
        .iter()
        .zip(&opaths)
        .map(|((_, d), p)| Entry {
            path: p,
            size: d.len() as u64,
            sha256: sha256::digest(d),
            pages_sha256: Some(sha256::digest(&list(d))),
        })
        .collect();
    let mut o = vec![0u8; encoded_len(&oentries)];
    encode_flagged(&mut o, &header, manifest::OTHERS, &oentries, |b| *pair.sk.sign(b, None))
        .unwrap();
    let mut files: Vec<(String, Vec<u8>)> = boot.to_vec();
    files.extend(others);
    files.push(("boot/gala.manifest".into(), m.clone()));
    files.push(("boot/gala.pages".into(), pages));
    files.push(("boot/limine/disk/gala.others".into(), o));
    Tree { release, files, manifest: m }
}

impl Tree {
    fn file(&self, path: &str) -> &[u8] {
        &self.files.iter().find(|(p, _)| p == path).unwrap().1
    }
}

/// A disk installed with `t` as `gala setup` lays it out: the tree under
/// /gala/<n>/, the loaders in EFI/BOOT and boot/limine; and another
/// system's file.
fn installed(t: &Tree) -> Image {
    let mut files: Vec<(String, Vec<u8>)> =
        t.files.iter().map(|(p, d)| (std::format!("gala/{}/{p}", t.release), d.clone())).collect();
    let conf = t.file("boot/limine/disk/limine.conf").to_vec();
    files.push(("EFI/BOOT/BOOTX64.EFI".into(), t.file("EFI/BOOT/BOOTX64.EFI").to_vec()));
    files.push(("EFI/BOOT/limine.conf".into(), conf.clone()));
    files.push((
        "boot/limine/limine-bios.sys".into(),
        t.file("boot/limine/disk/limine-bios.sys").to_vec(),
    ));
    files.push(("boot/limine/limine.conf".into(), conf));
    files.push(("EFI/Microsoft/Boot/bootmgfw.efi".into(), b"theirs".to_vec()));
    let refs: Vec<(&str, &[u8])> = files.iter().map(|(p, d)| (p.as_str(), d.as_slice())).collect();
    let mut img = vec![0u8; SECTORS as usize * SECTOR];
    let v = Volume { sectors: SECTORS, hidden: 2048, id: 7, label: *b"EFI SYSTEM " };
    write(&v, &refs, |s, b: &[u8]| -> Result<(), ()> {
        let at = s as usize * SECTOR;
        img[at..at + b.len()].copy_from_slice(b);
        Ok(())
    })
    .unwrap();
    Image(img)
}

/// The file at `path` as the kernel's reader reads it.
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
    let e = fs.open(path).ok()?;
    let mut out = vec![];
    fs.stream(&e, |b| out.extend_from_slice(b)).unwrap();
    Some(out)
}

/// Writes every file of `t` beside what is there.
fn install(img: &mut Image, t: &Tree) {
    let mut w = Writer::open(img, SECTORS).unwrap();
    for (p, d) in &t.files {
        write_file(&mut w, img, t.release, p, d, STAMP).unwrap();
    }
}

/// The commit's volume work: check, prepare, switch, clean (keeping
/// `keep`).
fn commit<I: Io>(io: &mut I, t: &Tree, keep: &[u64]) -> Result<(), Refusal<I::Error>>
where
    I::Error: core::fmt::Debug,
{
    let mut w = Writer::open(io, SECTORS)?;
    let m = manifest::verify(&t.manifest, &key().pk).unwrap();
    check_release(&w, io, &m, &t.manifest, &key().pk)?;
    let l = loaders(&w, io)?;
    prepare(&mut w, io, t.release, &l, STAMP)?;
    switch(&mut w, io, &l, &mut |_| {})?;
    clean(&mut w, io, keep, &mut |_| {})?;
    Ok(())
}

/// The release a loader directory boots, whole: its loader and config
/// both that release's, and that release's files all there and
/// checking out.
fn boots(img: &Image, dir: &str, loader: &str, trees: &[&Tree]) -> u64 {
    let conf = read(&img.0, &std::format!("{dir}/limine.conf")).unwrap();
    let exe = read(&img.0, &std::format!("{dir}/{loader}")).unwrap();
    let n = release_named(&conf).unwrap();
    let t = trees.iter().find(|t| t.release == n).unwrap();
    assert_eq!(conf, t.file("boot/limine/disk/limine.conf"), "{dir}: a config of release {n}");
    let want = if loader == BIOS_STAGE {
        t.file("boot/limine/disk/limine-bios.sys")
    } else {
        t.file("EFI/BOOT/BOOTX64.EFI")
    };
    assert_eq!(exe, want, "{dir}: the config of release {n} beside another loader");
    let mut io = img.clone();
    let w = Writer::open(&mut io, SECTORS).unwrap();
    let m = manifest::verify(&t.manifest, &key().pk).unwrap();
    check_release(&w, &mut io, &m, &t.manifest, &key().pk)
        .unwrap_or_else(|e| panic!("{dir} boots release {n}, which is not whole: {e}"));
    n
}

#[test]
fn a_release_written_beside_the_running_one_is_switched_to_and_the_old_removed() {
    let (old, new) = (tree(3, &key()), tree(4, &key()));
    let mut img = installed(&old);
    let w = Writer::open(&mut img, SECTORS).unwrap();
    assert_eq!(releases(&w, &mut img).unwrap(), [3]);
    let l = loaders(&w, &mut img).unwrap();
    let found: Vec<_> = l.iter().map(|l| (l.path().as_str().to_string(), l.efi)).collect();
    assert_eq!(
        found,
        [("/EFI/BOOT".to_string(), Some("BOOTX64.EFI")), ("/boot/limine".to_string(), None)]
    );
    assert_eq!(booted_by(&w, &mut img, &l[0]).unwrap(), Some(3));
    install(&mut img, &new);
    // Written again (an interrupted install going on): kept.
    let mut w = Writer::open(&mut img, SECTORS).unwrap();
    let f = &new.files[0];
    assert_eq!(write_file(&mut w, &mut img, 4, &f.0, &f.1, STAMP).unwrap(), Written::Kept);
    assert_eq!(releases(&w, &mut img).unwrap(), [3, 4]);
    // Nothing the firmware reads has changed yet.
    assert_eq!(boots(&img, "EFI/BOOT", "BOOTX64.EFI", &[&old, &new]), 3);
    commit(&mut img, &new, &[4]).unwrap();
    assert_eq!(boots(&img, "EFI/BOOT", "BOOTX64.EFI", &[&new]), 4);
    assert_eq!(boots(&img, "boot/limine", BIOS_STAGE, &[&new]), 4);
    let w = Writer::open(&mut img, SECTORS).unwrap();
    assert_eq!(releases(&w, &mut img).unwrap(), [4]);
    assert_eq!(read(&img.0, "EFI/BOOT.NXT/limine.conf"), None);
    assert_eq!(read(&img.0, "boot/LIMINE.NXT/limine.conf"), None);
    assert_eq!(read(&img.0, "EFI/Microsoft/Boot/bootmgfw.efi").unwrap(), b"theirs");
    if let Some(bad) = crate::fs::fatwrite::tests::fsck(&img.0, "release") {
        assert!(bad.is_empty(), "{bad}");
    }
}

#[test]
fn a_switch_cut_short_after_any_write_boots_one_release_whole() {
    let (old, new) = (tree(3, &key()), tree(4, &key()));
    let mut img = installed(&old);
    install(&mut img, &new);
    // The whole commit, keeping the running release (its files are still
    // served) as the commit does.
    let run = |io: &mut Cut| {
        let _ = commit(io, &new, &[3, 4]);
    };
    let mut probe = Cut { image: img.clone(), left: usize::MAX, writes: 0 };
    run(&mut probe);
    let total = probe.writes;
    assert!(total > 10, "{total} writes");
    let (mut olds, mut news) = (0, 0);
    for left in 0..=total {
        let mut cut = Cut { image: img.clone(), left, writes: 0 };
        run(&mut cut);
        let uefi = boots(&cut.image, "EFI/BOOT", "BOOTX64.EFI", &[&old, &new]);
        let bios = boots(&cut.image, "boot/limine", BIOS_STAGE, &[&old, &new]);
        if uefi == 3 {
            olds += 1
        } else {
            news += 1
        }
        // The loader directories switch one after the other: the BIOS
        // one never before the UEFI one.
        assert!(bios <= uefi, "after {left} of {total} writes");
        // And the volume is one the writer opens again, and the next
        // commit finishes from wherever this one stopped.
        let mut again = cut.image.clone();
        commit(&mut again, &new, &[3, 4]).unwrap();
        assert_eq!(boots(&again, "EFI/BOOT", "BOOTX64.EFI", &[&new]), 4);
        assert_eq!(boots(&again, "boot/limine", BIOS_STAGE, &[&new]), 4);
    }
    assert!(olds > 0 && news > 0);
}

#[test]
fn a_release_whose_files_are_not_its_lists_is_refused_with_nothing_switched() {
    let (old, new) = (tree(3, &key()), tree(4, &key()));
    let base = installed(&old);
    // A file changed after the release was signed.
    let mut img = base.clone();
    let mut bad = tree(4, &key());
    bad.files[1].1[100] ^= 1;
    install(&mut img, &bad);
    let before = img.0.clone();
    match commit(&mut img, &new, &[4]) {
        Err(Refusal::File { path, why }) => {
            assert_eq!(path.as_str(), "/gala/4/boot/kernel32.dll");
            assert_eq!(why, "not the bytes its list hashes");
        }
        other => panic!("{:?}", other.err()),
    }
    assert!(img.0 == before, "nothing is written");
    assert_eq!(boots(&img, "EFI/BOOT", "BOOTX64.EFI", &[&old]), 3);
    // A file missing, a page list changed, a loader changed.
    for (path, change) in [
        ("boot/x86/ntdll.dll", None),
        ("boot/gala.pages", Some(5usize)),
        ("EFI/BOOT/BOOTX64.EFI", Some(1)),
    ] {
        let mut img = base.clone();
        let mut t = tree(4, &key());
        match change {
            None => t.files.retain(|(p, _)| p != path),
            Some(at) => t.files.iter_mut().find(|(p, _)| p == path).unwrap().1[at] ^= 1,
        }
        install(&mut img, &t);
        let e = commit(&mut img, &new, &[4]).err().unwrap();
        assert!(std::format!("{e}").starts_with(&std::format!("/gala/4/{path}")), "{e}");
        assert_eq!(boots(&img, "EFI/BOOT", "BOOTX64.EFI", &[&old]), 3);
    }
    // The list of other files signed with another key.
    let mut img = base.clone();
    let mut t = tree(4, &key());
    let other = tree(4, &KeyPair::from_seed(Seed::new([1; 32])));
    let o = other.file("boot/limine/disk/gala.others").to_vec();
    t.files.iter_mut().find(|(p, _)| p == "boot/limine/disk/gala.others").unwrap().1 = o;
    install(&mut img, &t);
    assert!(matches!(commit(&mut img, &new, &[4]), Err(Refusal::Others(_))));
    assert_eq!(boots(&img, "EFI/BOOT", "BOOTX64.EFI", &[&old]), 3);
}

#[test]
fn paths_and_the_release_a_config_names() {
    assert_eq!(Path::in_release(12, "/boot/kernel").unwrap().as_str(), "/gala/12/boot/kernel");
    assert_eq!(
        Path::in_release(0, "EFI/BOOT/BOOTX64.EFI").unwrap().as_str(),
        "/gala/0/EFI/BOOT/BOOTX64.EFI"
    );
    assert_eq!(release_named(b"path: boot():/gala/41/boot/kernel#ab"), Some(41));
    assert_eq!(release_named(b"path: boot():/boot/kernel#ab"), None);
    assert_eq!(release_named(b"path: boot():/gala/x/boot"), None);
    let l = Loader { parent: "EFI", name: "gala", kind: Kind::Uefi, efi: None };
    assert_eq!(l.staging().as_str(), "GALA.NXT");
    assert_eq!(Step::ALL.iter().map(|s| s.number()).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 6, 7, 8]);
}
