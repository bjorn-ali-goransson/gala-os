//! The image tree's `boot/limine/limine.conf`, read as Limine reads the
//! entry gala's images have (xtask `make_iso`): the kernel's `path`, its
//! `cmdline`, then each `module_path` with the `module_string` after it.
//! A path is `boot():/<path in the tree>`, optionally followed by
//! `#<BLAKE2B>`; with `hash_mismatch_panic: yes` a file whose digest
//! differs is refused, as Limine refuses it.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::blake2b::Blake2b;

/// A file the entry names: where it is in the tree, the path Limine
/// gives the kernel (`/boot/...`), its digest if the config has one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRef {
    pub path: String,
    pub hash: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub kernel: Option<FileRef>,
    pub cmdline: String,
    /// The modules in order, each with its string (empty when none).
    pub modules: Vec<(FileRef, String)>,
    pub hash_mismatch_panic: bool,
}

fn file_ref(value: &str) -> Result<FileRef, String> {
    let rest = value
        .strip_prefix("boot():")
        .ok_or_else(|| format!("{value:?}: only boot():/ paths are read"))?;
    let (path, hash) = match rest.split_once('#') {
        Some((p, h)) => (p, Some(h.to_ascii_lowercase())),
        None => (rest, None),
    };
    if !path.starts_with('/') || path.split('/').any(|c| c == "..") {
        return Err(format!("{value:?}: not a path inside the tree"));
    }
    Ok(FileRef { path: path.to_string(), hash })
}

/// The first entry of `text` (gala's configs have one).
pub fn parse(text: &str) -> Result<Entry, String> {
    let mut e = Entry::default();
    let mut in_entry = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('/') {
            if in_entry {
                break;
            }
            in_entry = true;
            continue;
        }
        let Some((key, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        match (in_entry, key.trim()) {
            (false, "hash_mismatch_panic") => e.hash_mismatch_panic = value == "yes",
            (true, "protocol") if value != "limine" => {
                return Err(format!("protocol {value:?}: galavm boots the Limine protocol only"));
            }
            (true, "path" | "kernel_path") => e.kernel = Some(file_ref(value)?),
            (true, "cmdline" | "kernel_cmdline") => e.cmdline = value.to_string(),
            (true, "module_path") => e.modules.push((file_ref(value)?, String::new())),
            (true, "module_string" | "module_cmdline") => {
                if let Some(last) = e.modules.last_mut() {
                    last.1 = value.to_string();
                }
            }
            _ => {}
        }
    }
    if e.kernel.is_none() {
        return Err("the entry names no kernel (path:)".into());
    }
    Ok(e)
}

/// A file of the tree that is yet to be read.
#[derive(Clone, Debug)]
pub struct Source {
    at: PathBuf,
    /// Its path in the tree, for messages.
    path: String,
    len: u64,
    /// The digest it must have.
    want: Option<String>,
}

/// How much of a file is read, then digested, at a time: it is in the
/// processor's cache for the second.
const PIECE: usize = 256 << 10;

impl Source {
    /// `file` of the tree at `root`, its digest to be checked when the
    /// config gives one and asks for it.
    pub fn new(root: &Path, file: &FileRef, check: bool) -> Result<Source, String> {
        let at = root.join(file.path.trim_start_matches('/'));
        let len = fs::metadata(&at).map_err(|e| format!("{}: {e}", at.display()))?.len();
        let want = file.hash.clone().filter(|_| check);
        Ok(Source { at, path: file.path.clone(), len, want })
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Reads the file into `out`, `len` bytes long.
    pub fn read(&self, out: &mut [u8]) -> Result<(), String> {
        let failed = |e| format!("{}: {e}", self.at.display());
        let mut file = fs::File::open(&self.at).map_err(failed)?;
        let mut digest = Blake2b::default();
        for piece in out.chunks_mut(PIECE) {
            file.read_exact(piece).map_err(failed)?;
            if self.want.is_some() {
                digest.update(piece);
            }
        }
        match &self.want {
            Some(want) if digest.hex() != *want => Err(format!(
                "{}: its BLAKE2B is not {want}, which limine.conf has: refused \
                 (hash_mismatch_panic)",
                self.path
            )),
            _ => Ok(()),
        }
    }

    /// The file's bytes.
    pub fn bytes(&self) -> Result<Vec<u8>, String> {
        let mut bytes = vec![0; self.len as usize];
        self.read(&mut bytes)?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blake2b;

    #[test]
    fn reads_gala_entry() {
        let text = "timeout: 0\nhash_mismatch_panic: yes\nquiet: yes\n\n/gala-os\n    protocol: limine\n    \
                    path: boot():/boot/kernel#AB\n    cmdline: qemu_exit run=hello.exe noscreen\n    \
                    module_path: boot():/boot/hello.exe#cd\n    module_path: boot():/boot/gala.manifest\n    \
                    module_string: manifest\n";
        let e = parse(text).unwrap();
        assert!(e.hash_mismatch_panic);
        assert_eq!(
            e.kernel,
            Some(FileRef { path: "/boot/kernel".into(), hash: Some("ab".into()) })
        );
        assert_eq!(e.cmdline, "qemu_exit run=hello.exe noscreen");
        assert_eq!(e.modules.len(), 2);
        assert_eq!(e.modules[0].1, "");
        assert_eq!(
            e.modules[1],
            (FileRef { path: "/boot/gala.manifest".into(), hash: None }, "manifest".into())
        );
    }

    #[test]
    fn refuses_what_it_cannot_boot() {
        assert!(parse("/x\n    protocol: multiboot2\n    path: boot():/k\n").is_err());
        assert!(parse("/x\n    protocol: limine\n").is_err());
        assert!(parse("/x\n    path: boot():/../etc/passwd\n").is_err());
        assert!(parse("/x\n    path: hdd(1:1):/k\n").is_err());
    }

    #[test]
    fn checks_digests() {
        let dir = std::env::temp_dir().join(format!("galavm-config-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("boot")).unwrap();
        std::fs::write(dir.join("boot/m"), b"abc").unwrap();
        let good = FileRef { path: "/boot/m".into(), hash: Some(blake2b::hex(b"abc")) };
        let read = |file, check| Source::new(&dir, file, check)?.bytes();
        assert_eq!(read(&good, true).unwrap(), b"abc");
        let bad = FileRef { path: "/boot/m".into(), hash: Some(blake2b::hex(b"abd")) };
        assert!(read(&bad, true).unwrap_err().contains("refused"));
        assert!(read(&bad, false).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
