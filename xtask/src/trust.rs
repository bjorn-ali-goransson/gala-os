//! R8, the chain of trust (ARCHITECTURE "Chain of trust"), as xtask builds
//! it into every image:
//! - steps 2-3: every path in limine.conf ends in `#<BLAKE2B>` with
//!   `hash_mismatch_panic: yes`, and the config's own BLAKE2B is enrolled
//!   in the Limine executables shipped (`limine enroll-config`), so Limine
//!   refuses a changed config, kernel or module;
//! - steps 4-5: a manifest of the boot files (size, SHA-256, the SHA-256
//!   of their page lists) signed with the test key, shipped as the boot
//!   module `/boot/gala.manifest`, the page lists beside it in
//!   `/boot/gala.pages` (read by the kernel from the boot volume, not a
//!   module); the kernel is built with the key's public half
//!   (`GALA_TRUST_KEY`) and checks it;
//! - an installed disk's own config (`DISK_DIR`, `disk_config`): the plain
//!   boot files leave it for the boot table `/boot/gala.boot`, which the
//!   kernel serves from the boot volume, each page checked against its
//!   list; enrolled in the executables only a disk boots.
//!
//! The test key is made on first use in `target/trust/` (never committed).
//! `XTASK_UNSIGNED=1` builds as before R8: kernels without a key, no
//! manifest, no hashes, nothing enrolled.

use crate::{Result, manifest, sha256, target_dir};
use ed25519_compact::{KeyPair, Seed};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// How one image is signed (scenarios change it to test refusals).
#[derive(Clone, Copy)]
pub struct Signing {
    /// The manifest's release number and rollback floor.
    pub release: u64,
    pub floor: u64,
    /// Boot files (names in /boot) left out of the manifest.
    pub leave_out: &'static [&'static str],
    /// A copy of the kernel with bytes appended (a valid image no
    /// manifest lists), shipped as the boot module `kernel-unsigned`.
    pub unsigned_kernel: bool,
    /// A boot file changed after the config was written (Limine refuses it).
    pub tamper: Option<&'static str>,
    /// The config changed after it was enrolled (Limine refuses it).
    pub edit_config: bool,
    /// Limine's own output on the serial port (`serial: yes`).
    pub limine_serial: bool,
    /// A byte of this boot file's page list in `/boot/gala.pages` (a
    /// name in /boot) changed after sealing: the kernel refuses that list
    /// and does not serve the file (Limine does not read the lists).
    pub tamper_pages: Option<&'static str>,
}

/// The release a test image is signed as.
pub const DEFAULT: Signing = Signing {
    release: 1,
    floor: 1,
    leave_out: &[],
    unsigned_kernel: false,
    tamper: None,
    edit_config: false,
    limine_serial: false,
    tamper_pages: None,
};

/// Scenarios signed differently (by scenario name).
pub const SCENARIO_SIGNING: &[(&str, Signing)] = &[
    // Limine refuses a module changed after the config was written.
    ("boot_tampered", Signing { tamper: Some("hello.exe"), limine_serial: true, ..DEFAULT }),
    // Limine (UEFI) refuses a config changed after it was enrolled.
    ("boot_config_edited", Signing { edit_config: true, limine_serial: true, ..DEFAULT }),
    // The kernel refuses a page list that is not the manifest's.
    ("boot_pages_tampered", Signing { tamper_pages: Some("go_os.exe"), ..DEFAULT }),
    // The kernel refuses to hand over to an image not in the manifest.
    (
        "handover_unsigned_refused",
        Signing { unsigned_kernel: true, leave_out: &["kernel-unsigned"], ..DEFAULT },
    ),
    // The updater's scenarios run release 3 (floor 3); their feeds offer
    // release 4 (`feed::update_feeds`).
    ("update_refused_expired", RELEASE_3),
    ("update_refused_keys", RELEASE_3),
    ("update_refused_tampered", RELEASE_3),
    ("update_refused_rollback", RELEASE_3),
    ("update_refused_otherkey", RELEASE_3),
    ("update_refused_floor", RELEASE_3),
    ("update_staged", RELEASE_3),
    ("update_handover", RELEASE_3),
    ("update_installed", RELEASE_3),
    ("update_waits", RELEASE_3),
    ("update_waits_desktop", RELEASE_3),
    ("update_desktop", RELEASE_3),
    ("update_badfile", RELEASE_3),
    ("update_cut_1", RELEASE_3),
    ("update_cut_2", RELEASE_3),
    ("update_cut_3", RELEASE_3),
    ("update_cut_4", RELEASE_3),
    ("update_cut_5", RELEASE_3),
    ("update_cut_6", RELEASE_3),
    ("update_cut_7", RELEASE_3),
    ("update_cut_8", RELEASE_3),
];

const RELEASE_3: Signing = Signing { release: 3, floor: 3, ..DEFAULT };

/// Disk scenarios whose earlier boots run another release (the image is
/// made again, signed so).
pub const EARLIER_SIGNING: &[(&str, Signing)] =
    &[("rollback_refused", Signing { release: 2, floor: 2, ..DEFAULT })];

/// The signing an image named `name` (`test-<scenario>`) gets.
pub fn signing_for(name: &str) -> Signing {
    let scenario = crate::image_scenario(name);
    // A twin is signed as its x64 scenario is.
    let scenario = crate::twin_base(scenario).unwrap_or(scenario);
    SCENARIO_SIGNING.iter().find(|(n, _)| *n == scenario).map_or(DEFAULT, |(_, s)| *s)
}

/// `XTASK_UNSIGNED=1`: images and kernels as before R8.
pub fn unsigned() -> bool {
    env::var_os("XTASK_UNSIGNED").is_some_and(|v| v != "0")
}

fn key_dir() -> PathBuf {
    target_dir().join("trust")
}

/// The test signing key: its 32-byte seed in `target/trust/test-signing.seed`,
/// made from the system's random source the first time.
pub fn test_key() -> Result<KeyPair> {
    named_key("test-signing")
}

/// A test key by name: its 32-byte seed in `target/trust/<name>.seed`, made
/// from the system's random source the first time (the public half beside
/// it in `<name>.pub`).
pub fn named_key(name: &str) -> Result<KeyPair> {
    key_in(&key_dir(), name)
}

fn key_in(dir: &Path, name: &str) -> Result<KeyPair> {
    let path = dir.join(format!("{name}.seed"));
    let seed = match fs::read(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            make_seed(dir, name, &path)?;
            // Whoever's seed it became: another thread or process may have
            // made the key meanwhile.
            fs::read(&path)
        }
        read => read,
    }
    .map_err(|e| format!("reading {path:?}: {e}"))?;
    let seed = Seed::from_slice(&seed).map_err(|e| format!("{}: {e}", path.display()))?;
    KeyPair::try_from_seed(seed).map_err(|e| format!("{}: {e}", path.display()))
}

/// Makes the seed `path`, unless someone else does first. It is written
/// under a name of its own and then linked to `path`, which fails where
/// one is already: a reader finds no seed or a whole one, and never one
/// that another replaces.
fn make_seed(dir: &Path, name: &str, path: &Path) -> Result {
    use std::sync::atomic::{AtomicU32, Ordering};
    static MADE: AtomicU32 = AtomicU32::new(0);
    let mut seed = vec![0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut seed))
        .map_err(|e| format!("reading /dev/urandom: {e}"))?;
    let pair = KeyPair::try_from_seed(Seed::from_slice(&seed).map_err(|e| e.to_string())?)
        .map_err(|e| format!("test key: {e}"))?;
    fs::create_dir_all(dir).map_err(|e| format!("creating {dir:?}: {e}"))?;
    let n = MADE.fetch_add(1, Ordering::Relaxed);
    let own = dir.join(format!("{name}.{}-{n}.new", std::process::id()));
    let linked = write_private(&own, &seed).map(|()| fs::hard_link(&own, path));
    let _ = fs::remove_file(&own);
    match linked? {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
        Err(e) => return Err(format!("linking {own:?} to {path:?}: {e}")),
    }
    let _ = fs::write(dir.join(format!("{name}.pub")), format!("{}\n", hex(&pair.pk[..])));
    eprintln!(
        "xtask: made the test key {} (id {:016x})",
        path.display(),
        manifest::key_id(&pair.pk)
    );
    Ok(())
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> Result {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|e| format!("writing {path:?}: {e}"))
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> Result {
    fs::write(path, bytes).map_err(|e| format!("writing {path:?}: {e}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The environment variable that holds the release key (CI's: the
/// Ed25519 seed as 64 hex digits, from the private key bucket,
/// `.github/feed-keys.sh`).
pub const RELEASE_KEY_VAR: &str = "GALA_RELEASE_KEY";

/// The key releases are signed with and kernels trust: the release key
/// from `GALA_RELEASE_KEY` when it is set (then never the test key; set
/// but empty or not a seed is an error, the value never shown), else the
/// test key. Its source in words, for the logs.
pub fn release_key() -> Result<(KeyPair, &'static str)> {
    match env::var_os(RELEASE_KEY_VAR) {
        None => Ok((test_key()?, "the test key in target/trust")),
        Some(v) => Ok((parse_release_key(&v.to_string_lossy())?, RELEASE_KEY_VAR)),
    }
}

/// `GALA_RELEASE_KEY`'s value: 64 hex digits (the seed), surrounding
/// white space and `#` comment lines allowed. No message shows any of it.
pub fn parse_release_key(text: &str) -> Result<KeyPair> {
    let words: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .flat_map(str::split_whitespace)
        .collect();
    let seed = match words.as_slice() {
        [] => {
            return Err(format!(
                "{RELEASE_KEY_VAR} is set but empty (a secret this job cannot see?); the test \
                 key is not used in its place"
            ));
        }
        // `release <seed>`, as `feed release-keygen` writes it.
        ["release", seed] | [seed] => *seed,
        _ => return Err(format!("{RELEASE_KEY_VAR} is not one seed (its value is not shown)")),
    };
    let bytes = tuf::unhex::<32>(seed)
        .ok_or_else(|| format!("{RELEASE_KEY_VAR}: the seed is not 64 hex digits (not shown)"))?;
    KeyPair::try_from_seed(Seed::new(bytes)).map_err(|e| format!("{RELEASE_KEY_VAR}: {e}"))
}

/// Builds the kernel with the release key's public half (`GALA_TRUST_KEY`),
/// unless `XTASK_UNSIGNED` is set, and with no incremental cache.
///
/// No incremental cache, for every kernel build: the kernel is built in
/// 1024 codegen units (the root Cargo.toml says why), and at that many an
/// incremental rebuild has produced an rlib whose unit for one module
/// refers to another module's private statics and anonymous constants
/// under names no unit defines -- the link then fails with `undefined
/// hidden symbol: kernel::nt::<module>::<STATIC> (.llvm.<id>)` (or
/// `anon.<hash>.<n>.llvm.<id>`) while the same sources link clean with
/// `CARGO_INCREMENTAL=0`. A kernel is built once per profile and process
/// here, so the cache saves little.
pub fn kernel_env(cmd: &mut Command) -> Result {
    cmd.env("CARGO_INCREMENTAL", "0");
    if unsigned() {
        cmd.env_remove("GALA_TRUST_KEY");
    } else {
        cmd.env("GALA_TRUST_KEY", hex(&release_key()?.0.pk[..]));
    }
    Ok(())
}

/// How many processes hash an image's files side by side.
const HASHERS: usize = 4;

/// Hashes `files` with a coreutils tool (`b2sum`, `sha256sum`), hex
/// digests in order: `HASHERS` processes, each file with the one that has
/// the least to read so far, the largest files first (an image with
/// Chromium in it is a gigabyte, half of it one file with its symbols).
fn hash_files(tool: &str, files: &[PathBuf]) -> Result<Vec<String>> {
    let size = |i: usize| fs::metadata(&files[i]).map_or(0, |m| m.len());
    let mut order: Vec<(u64, usize)> = (0..files.len()).map(|i| (size(i), i)).collect();
    order.sort_unstable_by(|a, b| b.cmp(a));
    let mut shares = vec![(0u64, Vec::new()); HASHERS];
    for (bytes, i) in order {
        if let Some(share) = shares.iter_mut().min_by_key(|s| s.0) {
            share.0 += bytes;
            share.1.push(i);
        }
    }
    let mut digests = vec![String::new(); files.len()];
    let hash = |share: Vec<usize>| {
        let named: Vec<PathBuf> = share.iter().map(|&i| files[i].clone()).collect();
        hash_share(tool, &named).map(|d| share.into_iter().zip(d).collect::<Vec<_>>())
    };
    std::thread::scope(|s| {
        let hash = &hash;
        let running: Vec<_> = shares.into_iter().map(|(_, v)| s.spawn(move || hash(v))).collect();
        for r in running {
            for (i, d) in r.join().map_err(|_| format!("{tool}: a hashing thread died"))?? {
                digests[i] = d;
            }
        }
        Ok(digests)
    })
}

/// One process's share of `hash_files`.
fn hash_share(tool: &str, files: &[PathBuf]) -> Result<Vec<String>> {
    if files.is_empty() {
        return Ok(Vec::new());
    }
    let out = Command::new(tool)
        .arg("--")
        .args(files)
        .output()
        .map_err(|e| format!("running {tool}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{tool} failed: {}", String::from_utf8_lossy(&out.stderr)));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let digests: Vec<String> =
        text.lines().filter_map(|l| l.split_whitespace().next()).map(str::to_string).collect();
    if digests.len() != files.len() {
        return Err(format!("{tool}: {} digests for {} files", digests.len(), files.len()));
    }
    Ok(digests)
}

fn unhex32(s: &str) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    if s.len() != 64 {
        return Err(format!("not a SHA-256: {s}"));
    }
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

/// Seals the image tree `iso_root` whose limine.conf is `config` (not
/// written yet): the signed manifest, the config's hashes, the enrolled
/// executables; then what `signing` changes on purpose. Also an
/// installed disk's own config (`DISK_DIR`): the same without the boot
/// files the kernel reads from the boot volume (`disk_config`), enrolled
/// in the executables only a disk boots.
pub fn seal(iso_root: &Path, config: &str, signing: &Signing) -> Result<String> {
    let boot = iso_root.join("boot");
    let conf_path = boot.join("limine/limine.conf");
    let disk_dir = iso_root.join(DISK_DIR);
    fs::create_dir_all(&disk_dir).map_err(|e| format!("creating {disk_dir:?}: {e}"))?;
    let disk_conf_path = disk_dir.join("limine.conf");
    if unsigned() {
        let (disk_config, table) = disk_config(config);
        fs::write(boot.join(TABLE_NAME), table)
            .map_err(|e| format!("writing {TABLE_NAME}: {e}"))?;
        fs::write(&disk_conf_path, disk_config)
            .map_err(|e| format!("writing {disk_conf_path:?}: {e}"))?;
        fs::write(&conf_path, config).map_err(|e| format!("writing {conf_path:?}: {e}"))?;
        return Ok(config.to_string());
    }
    let mut config = config.to_string();
    if signing.unsigned_kernel {
        let mut image =
            fs::read(boot.join("kernel")).map_err(|e| format!("reading kernel: {e}"))?;
        image.extend_from_slice(b"UNSIGNED");
        fs::write(boot.join("kernel-unsigned"), image)
            .map_err(|e| format!("writing kernel-unsigned: {e}"))?;
        config += "    module_path: boot():/boot/kernel-unsigned\n";
    }
    // The installed disk's config and its boot table (in the manifest
    // like any boot file).
    let (mut disk_config, table) = disk_config(&config);
    fs::write(boot.join(TABLE_NAME), table).map_err(|e| format!("writing {TABLE_NAME}: {e}"))?;
    // Step 4-5: the manifest of every file in /boot (the kernel and the
    // modules), but those left out on purpose.
    let mut names: Vec<String> = fs::read_dir(&boot)
        .map_err(|e| format!("reading {boot:?}: {e}"))?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| !signing.leave_out.contains(&n.as_str()))
        // What sealing writes: the manifest and the page lists.
        .filter(|n| n != "gala.manifest" && n != PAGES_NAME)
        .collect();
    // The 32-bit DLLs (boot/x86: their names are often the 64-bit ones').
    if let Ok(dir) = fs::read_dir(boot.join("x86")) {
        names.extend(
            dir.filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                .filter_map(|e| e.file_name().into_string().ok())
                .map(|n| format!("x86/{n}")),
        );
    }
    names.sort();
    let paths: Vec<PathBuf> = names.iter().map(|n| boot.join(n)).collect();
    let sha = hash_files("sha256sum", &paths)?;
    let mut entries = Vec::new();
    let mut pages = Vec::new();
    // Where each file's list starts in the lists' file.
    let mut list_at = std::collections::HashMap::new();
    let full_paths: Vec<String> = names.iter().map(|n| format!("/boot/{n}")).collect();
    for ((path, file), hash) in full_paths.iter().zip(&paths).zip(&sha) {
        let size = fs::metadata(file).map_err(|e| format!("{file:?}: {e}"))?.len();
        let list = page_list(file, hash, size)?;
        let pages_sha256 = Some(sha256::digest(&list));
        list_at.insert(path.clone(), pages.len());
        pages.extend_from_slice(&list);
        entries.push(manifest::Entry { path, size, sha256: unhex32(hash)?, pages_sha256 });
    }
    // The page lists, in the entries' order (`manifest::PAGES_PATH`).
    fs::write(boot.join(PAGES_NAME), &pages).map_err(|e| format!("writing {PAGES_NAME}: {e}"))?;
    let (key, source) = release_key()?;
    if env::var_os(RELEASE_KEY_VAR).is_some() {
        eprintln!(
            "xtask: manifest: release {} (floor {}) signed with the release key (id {:016x}, from \
             {source})",
            signing.release,
            signing.floor,
            manifest::key_id(&key.pk)
        );
    }
    let header = manifest::Header {
        release: signing.release,
        floor: signing.floor,
        key_id: manifest::key_id(&key.pk),
    };
    let mut bytes = vec![0u8; manifest::encoded_len(&entries)];
    manifest::encode(&mut bytes, &header, &entries, |m| *key.sk.sign(m, None))
        .ok_or("manifest: a path is too long")?;
    fs::write(boot.join("gala.manifest"), &bytes)
        .map_err(|e| format!("writing gala.manifest: {e}"))?;
    let manifest_module =
        "    module_path: boot():/boot/gala.manifest\n    module_string: manifest\n";
    config += manifest_module;
    disk_config += manifest_module;
    // An installed disk keeps each release in a directory of its own
    // (`/gala/<release>/`, the tree as it is): its config names the files
    // there, so a new release goes beside the old one and the loader is
    // switched to it in one write (kernel/src/fs/release.rs).
    let disk_config = in_release_dir(&disk_config, signing.release);

    // Steps 2-3: `#<BLAKE2B>` after every path, Limine refusing a mismatch.
    let sealed = hashed(iso_root, &config, signing)?;
    fs::write(&conf_path, &sealed).map_err(|e| format!("writing {conf_path:?}: {e}"))?;
    let disk_sealed = hashed(iso_root, &disk_config, signing)?;
    fs::write(&disk_conf_path, &disk_sealed)
        .map_err(|e| format!("writing {disk_conf_path:?}: {e}"))?;
    let conf_hash = hash_files("b2sum", &[conf_path.clone(), disk_conf_path])?;
    enroll(iso_root, &conf_hash[0], &conf_hash[1])?;
    // The release's other files an installed disk boots with (its loader
    // and the config enrolled in it), signed as a list of their own: the
    // updater's kernel checks each before it writes it.
    others_list(iso_root, signing, &key)?;

    // What a scenario changes after sealing, for Limine to find.
    if let Some(name) = signing.tamper {
        let path = boot.join(name);
        let mut b = fs::read(&path).map_err(|e| format!("reading {path:?}: {e}"))?;
        let at = b.len() / 2;
        b[at] ^= 0x01;
        fs::write(&path, b).map_err(|e| format!("writing {path:?}: {e}"))?;
    }
    if let Some(name) = signing.tamper_pages {
        let path = boot.join(PAGES_NAME);
        let mut b = fs::read(&path).map_err(|e| format!("reading {path:?}: {e}"))?;
        let at = *list_at
            .get(&format!("/boot/{name}"))
            .ok_or_else(|| format!("tamper_pages: no {name} in /boot"))?;
        b[at] ^= 0x01;
        fs::write(&path, b).map_err(|e| format!("writing {path:?}: {e}"))?;
    }
    if signing.edit_config {
        let edited = sealed.replacen("timeout: 0", "timeout: 1", 1);
        fs::write(&conf_path, &edited).map_err(|e| format!("writing {conf_path:?}: {e}"))?;
        return Ok(edited);
    }
    Ok(sealed)
}

/// Writes `<root>/boot/gala.manifest` for a release made of the files in
/// `<root>/boot` (an update scenario's release: its kernel and what else
/// it ships), signed with `key` as release `release` with floor `floor`.
/// The page lists are hashed into it as `seal` does, though such a
/// release is never booted from a volume.
pub fn release_manifest(root: &Path, release: u64, floor: u64, key: &KeyPair) -> Result {
    let boot = root.join("boot");
    let mut names: Vec<String> = fs::read_dir(&boot)
        .map_err(|e| format!("reading {boot:?}: {e}"))?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n != "gala.manifest")
        .collect();
    names.sort();
    let paths: Vec<PathBuf> = names.iter().map(|n| boot.join(n)).collect();
    let sha = hash_files("sha256sum", &paths)?;
    let full: Vec<String> = names.iter().map(|n| format!("/boot/{n}")).collect();
    let mut entries = Vec::new();
    for ((path, file), hash) in full.iter().zip(&paths).zip(&sha) {
        let size = fs::metadata(file).map_err(|e| format!("{file:?}: {e}"))?.len();
        let list = page_list(file, hash, size)?;
        entries.push(manifest::Entry {
            path,
            size,
            sha256: unhex32(hash)?,
            pages_sha256: Some(sha256::digest(&list)),
        });
    }
    let header = manifest::Header { release, floor, key_id: manifest::key_id(&key.pk) };
    let mut bytes = vec![0u8; manifest::encoded_len(&entries)];
    manifest::encode(&mut bytes, &header, &entries, |m| *key.sk.sign(m, None))
        .ok_or("manifest: a path is too long")?;
    fs::write(boot.join("gala.manifest"), &bytes).map_err(|e| format!("writing gala.manifest: {e}"))
}

/// `config` with `#<BLAKE2B>` after every path (of a file in `iso_root`)
/// and Limine's refusal of a mismatch turned on.
fn hashed(iso_root: &Path, config: &str, signing: &Signing) -> Result<String> {
    let mut referenced = Vec::new();
    for line in config.lines() {
        if let Some((_, rest)) = line.split_once("boot():/") {
            // A file of the release directory is the tree's.
            referenced.push(iso_root.join(tree_path(rest)));
        }
    }
    let b2 = hash_files("b2sum", &referenced)?;
    let mut hashes = b2.iter();
    let mut sealed = String::new();
    let header_lines = if signing.limine_serial {
        "hash_mismatch_panic: yes\nserial: yes\n"
    } else {
        "hash_mismatch_panic: yes\n"
    };
    for (i, line) in config.lines().enumerate() {
        sealed += line;
        if line.contains("boot():/") {
            sealed += "#";
            sealed += hashes.next().ok_or("b2sum: a digest is missing")?;
        }
        sealed += "\n";
        if i == 0 {
            sealed += header_lines;
        }
    }
    Ok(sealed)
}

/// Where an installed disk keeps each release: `/gala/<release>/`.
pub const RELEASES_DIR: &str = "gala";

/// `config` (an installed disk's) with every `boot():/` path in release
/// `release`'s directory.
pub fn in_release_dir(config: &str, release: u64) -> String {
    config.replace("boot():/", &format!("boot():/{RELEASES_DIR}/{release}/"))
}

/// A path on an installed disk's volume (after `boot():/`) as the tree's:
/// `gala/<n>/` taken off.
fn tree_path(path: &str) -> &str {
    let Some(rest) = path.strip_prefix(RELEASES_DIR).and_then(|r| r.strip_prefix('/')) else {
        return path;
    };
    match rest.split_once('/') {
        Some((n, tree)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => tree,
        _ => path,
    }
}

/// The release that `config` (an installed disk's) names files of: the
/// `<n>` of its first `boot():/gala/<n>/`.
pub fn release_named(config: &str) -> Option<u64> {
    let (_, rest) = config.split_once(&format!("boot():/{RELEASES_DIR}/"))?;
    let (n, _) = rest.split_once('/')?;
    n.parse().ok()
}

/// The list of a release's other files (`manifest::OTHERS_PATH`): the
/// files an installed disk boots with beyond the manifest's (the UEFI
/// loader, the installed disk's config and the BIOS stage enrolled with
/// it), signed with the manifest's key and release.
pub const OTHERS_NAME: &str = "gala.others";

fn others_list(iso_root: &Path, signing: &Signing, key: &KeyPair) -> Result {
    let mut names: Vec<String> = [false, true]
        .into_iter()
        .map(|a| format!("EFI/BOOT/{}", crate::limine_efi(a)))
        .filter(|p| iso_root.join(p).exists())
        .collect();
    names.push(format!("{DISK_DIR}/limine.conf"));
    names.push(format!("{DISK_DIR}/limine-bios.sys"));
    let paths: Vec<PathBuf> = names.iter().map(|n| iso_root.join(n)).collect();
    let sha = hash_files("sha256sum", &paths)?;
    let full: Vec<String> = names.iter().map(|n| format!("/{n}")).collect();
    let mut entries = Vec::new();
    for ((path, file), hash) in full.iter().zip(&paths).zip(&sha) {
        let size = fs::metadata(file).map_err(|e| format!("{file:?}: {e}"))?.len();
        let list = page_list(file, hash, size)?;
        entries.push(manifest::Entry {
            path,
            size,
            sha256: unhex32(hash)?,
            pages_sha256: Some(sha256::digest(&list)),
        });
    }
    let header = manifest::Header {
        release: signing.release,
        floor: signing.floor,
        key_id: manifest::key_id(&key.pk),
    };
    let mut bytes = vec![0u8; manifest::encoded_len(&entries)];
    manifest::encode_flagged(&mut bytes, &header, manifest::OTHERS, &entries, |m| {
        *key.sk.sign(m, None)
    })
    .ok_or("the list of other files: a path is too long")?;
    let to = iso_root.join(DISK_DIR).join(OTHERS_NAME);
    fs::write(&to, &bytes).map_err(|e| format!("writing {to:?}: {e}"))
}

/// Where an image keeps an installed disk's own Limine files: its config
/// and the BIOS stage enrolled with it. `gala setup` (and `boot_disk`)
/// put them in `boot/limine/` in place of the CD's (`as_installed`).
pub const DISK_DIR: &str = "boot/limine/disk";

/// The boot table in /boot: what an installed disk's config leaves to the
/// kernel (`disk_config`), a line `<module string>\t<path>` a file. Its
/// module string (`fs::bootvol::TABLE_STRING`).
pub const TABLE_NAME: &str = "gala.boot";
pub const TABLE_STRING: &str = "boot table";

/// An installed disk's config made from the CD's, `config`, and its boot
/// table: the boot files the kernel can read itself (plain files: not a
/// directory tree, the registry, the manifest or a kernel to hand over
/// to) leave the config for the table, which is a module instead.
pub fn disk_config(config: &str) -> (String, String) {
    let mut lines = config.lines().peekable();
    let (mut disk, mut table) = (String::new(), String::new());
    while let Some(line) = lines.next() {
        let Some(path) = line.trim_start().strip_prefix("module_path: boot():") else {
            disk += line;
            disk += "\n";
            continue;
        };
        let string = lines
            .peek()
            .and_then(|l| l.trim_start().strip_prefix("module_string: "))
            .map(str::to_string);
        if string.is_some() {
            lines.next();
        }
        let s = string.as_deref().unwrap_or("");
        let kept = s.starts_with("tar:")
            || s.starts_with("tarw:")
            || s == "registry"
            || s == "manifest"
            // A kernel to hand over to: kernel-next, kernel-gala,
            // kernel-unsigned (not kernel32.dll).
            || path.starts_with("/boot/kernel-");
        if kept {
            disk += line;
            disk += "\n";
            if let Some(s) = &string {
                disk += &format!("    module_string: {s}\n");
            }
        } else {
            table += &format!("{s}\t{path}\n");
        }
    }
    disk +=
        &format!("    module_path: boot():/boot/{TABLE_NAME}\n    module_string: {TABLE_STRING}\n");
    (disk, table)
}

/// Makes the image tree `tree` an installed disk's, as `gala setup`
/// installs it (user/setup's `installed`). A release whose disk config
/// names a release directory: the whole tree in `gala/<release>/`, and
/// the loader's directories (`EFI/BOOT` with the config beside the UEFI
/// loader, `boot/limine` with the BIOS stage) holding copies of the
/// loader and the config sealed with it. Else (an unsigned build): the
/// files in `DISK_DIR` in place of their namesakes in `boot/limine/`.
pub fn as_installed(tree: &Path) -> Result {
    let conf = tree.join(DISK_DIR).join("limine.conf");
    let text = fs::read_to_string(&conf).unwrap_or_default();
    if let Some(n) = release_named(&text) {
        let dir = tree.join(RELEASES_DIR).join(n.to_string());
        fs::create_dir_all(&dir).map_err(|e| format!("creating {dir:?}: {e}"))?;
        for e in fs::read_dir(tree).map_err(|e| format!("reading {tree:?}: {e}"))? {
            let e = e.map_err(|e| e.to_string())?;
            if e.file_name() == RELEASES_DIR {
                continue;
            }
            let to = dir.join(e.file_name());
            fs::rename(e.path(), &to).map_err(|err| format!("moving {:?}: {err}", e.path()))?;
        }
        let copy = |from: &str, to: &str| -> Result {
            let (from, to) = (dir.join(from), tree.join(to));
            if let Some(p) = to.parent() {
                fs::create_dir_all(p).map_err(|e| format!("creating {p:?}: {e}"))?;
            }
            fs::copy(&from, &to).map(|_| ()).map_err(|e| format!("copying {from:?}: {e}"))
        };
        for a in [false, true] {
            let efi = format!("EFI/BOOT/{}", crate::limine_efi(a));
            if dir.join(&efi).exists() {
                copy(&efi, &efi)?;
            }
        }
        copy(&format!("{DISK_DIR}/limine.conf"), "EFI/BOOT/limine.conf")?;
        copy(&format!("{DISK_DIR}/limine-bios.sys"), "boot/limine/limine-bios.sys")?;
        copy(&format!("{DISK_DIR}/limine.conf"), "boot/limine/limine.conf")?;
        return Ok(());
    }
    let dir = tree.join(DISK_DIR);
    let Ok(entries) = fs::read_dir(&dir) else { return Ok(()) };
    for e in entries.filter_map(|e| e.ok()) {
        let to = tree.join("boot/limine").join(e.file_name());
        fs::rename(e.path(), &to)
            .map_err(|err| format!("moving {:?} to {to:?}: {err}", e.path()))?;
    }
    fs::remove_dir(&dir).map_err(|e| format!("removing {dir:?}: {e}"))
}

/// The page lists' file in /boot (`manifest::PAGES_PATH`).
const PAGES_NAME: &str = "gala.pages";

/// The page list of `file` (`size` bytes, SHA-256 `sha` in hex): the
/// SHA-256 of each `manifest::PAGE` of it. Cached in `target/page-lists`
/// under the file's SHA-256, since most files are the same in every image
/// a test run makes (xtask's SHA-256 is unoptimized: about 50 MiB of boot
/// files would take seconds an image).
fn page_list(file: &Path, sha: &str, size: u64) -> Result<Vec<u8>> {
    let want = manifest::page_list_len(size) as usize;
    let dir = target_dir().join("page-lists");
    let cached = dir.join(sha);
    if let Ok(list) = fs::read(&cached)
        && list.len() == want
    {
        return Ok(list);
    }
    let data = fs::read(file).map_err(|e| format!("reading {file:?}: {e}"))?;
    if data.len() as u64 != size {
        return Err(format!("{file:?} changed while it was sealed"));
    }
    let mut list = Vec::with_capacity(want);
    for page in data.chunks(manifest::PAGE as usize) {
        list.extend_from_slice(&sha256::digest(page));
    }
    // Written aside and renamed: images are sealed in parallel, by other
    // xtasks and by this one's threads, so the temporary name is one no
    // other writer has (a name of the process alone is shared by its
    // threads, and one's rename takes the other's file away).
    static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    fs::create_dir_all(&dir).map_err(|e| format!("creating {dir:?}: {e}"))?;
    let temp = dir.join(format!("{sha}.{}.{n}", std::process::id()));
    fs::write(&temp, &list).map_err(|e| format!("writing {temp:?}: {e}"))?;
    fs::rename(&temp, &cached).map_err(|e| format!("renaming {temp:?}: {e}"))?;
    Ok(list)
}

/// Where Limine keeps the enrolled config hash: right after this marker in
/// each of its executables (`limine enroll-config` writes there).
const CONFIG_HASH_MARKER: &[u8] = b"++CONFIG_B2SUM_SIGNATURE++";

/// Enrolls the configs' BLAKE2Bs (128 hex digits each) in the image's
/// Limine executables (`limine enroll-config`): the CD's (`cd`) in
/// limine-bios.sys (BIOS from a CD) and limine-uefi-cd.bin (the EFI system
/// partition image that UEFI boots from a CD or USB stick, holding the
/// executables for every architecture, each patched the same way); the
/// installed disk's (`disk`) in the tree's `EFI/BOOT` one (BOOTX64.EFI, or
/// BOOTAA64.EFI in an aarch64 image, `crate::limine_efi`), which only a
/// disk boots, and in a copy of limine-bios.sys in `DISK_DIR` (BIOS from
/// the disk).
fn enroll(iso_root: &Path, cd: &str, disk: &str) -> Result {
    let limine = crate::fetch_limine()?.join("limine");
    let efi = [false, true]
        .into_iter()
        .map(|aarch64| iso_root.join("EFI/BOOT").join(crate::limine_efi(aarch64)))
        .find(|p| p.exists())
        .ok_or_else(|| format!("{}: no Limine UEFI executable in EFI/BOOT", iso_root.display()))?;
    let bios = iso_root.join("boot/limine/limine-bios.sys");
    let disk_bios = iso_root.join(DISK_DIR).join("limine-bios.sys");
    fs::copy(&bios, &disk_bios).map_err(|e| format!("copying {bios:?}: {e}"))?;
    for (exe, hash) in [(efi, disk), (disk_bios, disk), (bios, cd)] {
        crate::run_quiet(
            Command::new(&limine).arg("enroll-config").arg("--quiet").arg(&exe).arg(hash),
        )?;
    }
    let esp = iso_root.join("boot/limine/limine-uefi-cd.bin");
    let mut image = fs::read(&esp).map_err(|e| format!("reading {esp:?}: {e}"))?;
    let n = enroll_bytes(&mut image, cd.as_bytes());
    if n == 0 {
        return Err(format!("{}: no Limine executable to enroll", esp.display()));
    }
    fs::write(&esp, image).map_err(|e| format!("writing {esp:?}: {e}"))
}

/// Writes `hash` after every CONFIG_HASH_MARKER in `image`; how many.
fn enroll_bytes(image: &mut [u8], hash: &[u8]) -> usize {
    let mut n = 0;
    let mut at = 0;
    while let Some(i) =
        image[at..].windows(CONFIG_HASH_MARKER.len()).position(|w| w == CONFIG_HASH_MARKER)
    {
        let start = at + i + CONFIG_HASH_MARKER.len();
        if start + hash.len() > image.len() {
            break;
        }
        image[start..start + hash.len()].copy_from_slice(hash);
        n += 1;
        at = start + hash.len();
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_lists_of_the_same_file_made_at_once_all_come_through() {
        // Images are sealed on several threads, and the same file is in
        // most of them: every thread that misses the cache writes it.
        let dir = std::env::temp_dir().join(format!("page-list-race-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("file");
        let data: Vec<u8> = (0..3 * manifest::PAGE as usize + 7).map(|i| (i * 31) as u8).collect();
        fs::write(&file, &data).unwrap();
        // A name no earlier run has cached.
        let nanos =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let sha = format!("race-{}-{nanos}", std::process::id());
        let lists: Vec<_> = std::thread::scope(|s| {
            let runs: Vec<_> =
                (0..8).map(|_| s.spawn(|| page_list(&file, &sha, data.len() as u64))).collect();
            runs.into_iter().map(|r| r.join().unwrap()).collect()
        });
        let _ = fs::remove_file(target_dir().join("page-lists").join(&sha));
        let _ = fs::remove_dir_all(&dir);
        for list in lists {
            assert_eq!(list.unwrap().len(), manifest::page_list_len(data.len() as u64) as usize);
        }
    }

    #[test]
    fn a_key_made_by_several_at_once_is_one_whole_key() {
        // A fresh checkout has no key, and the first tests to want it run
        // at the same time.
        let dir = std::env::temp_dir().join(format!("key-race-{}", std::process::id()));
        for round in 0..200 {
            let name = format!("k{round}");
            let start = std::sync::Barrier::new(8);
            let keys: Vec<_> = std::thread::scope(|s| {
                let make = || {
                    start.wait();
                    key_in(&dir, &name)
                };
                let runs: Vec<_> = (0..8).map(|_| s.spawn(make)).collect();
                runs.into_iter().map(|r| r.join().unwrap()).collect()
            });
            let ids: Vec<_> = keys.into_iter().map(|k| manifest::key_id(&k.unwrap().pk)).collect();
            assert!(ids.iter().all(|id| *id == ids[0]), "round {round}: {ids:x?}");
            let files = fs::read_dir(&dir).unwrap().count();
            assert_eq!(files, 2 * (round + 1), "only the seeds and their public halves stay");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_installed_disks_config_leaves_plain_files_to_the_boot_table() {
        let cd = "timeout: 0\n/gala-os\n    path: boot():/boot/kernel\n    cmdline: run=a.exe\n    \
                  module_path: boot():/boot/kernel-next\n    \
                  module_path: boot():/boot/a.exe\n    \
                  module_path: boot():/boot/kernel32.dll\n    module_string: Windows/System32\n    \
                  module_path: boot():/boot/x.tree.tar\n    module_string: tar:Program Files/X\n    \
                  module_path: boot():/boot/keys.reg\n    module_string: registry\n    \
                  module_path: boot():/boot/x86/kernel32.dll\n    module_string: Windows/SysWOW64\n";
        let (disk, table) = disk_config(cd);
        assert_eq!(
            table,
            "\t/boot/a.exe\nWindows/System32\t/boot/kernel32.dll\n\
             Windows/SysWOW64\t/boot/x86/kernel32.dll\n"
        );
        assert_eq!(
            disk,
            "timeout: 0\n/gala-os\n    path: boot():/boot/kernel\n    cmdline: run=a.exe\n    \
             module_path: boot():/boot/kernel-next\n    \
             module_path: boot():/boot/x.tree.tar\n    module_string: tar:Program Files/X\n    \
             module_path: boot():/boot/keys.reg\n    module_string: registry\n    \
             module_path: boot():/boot/gala.boot\n    module_string: boot table\n"
        );
    }
}
