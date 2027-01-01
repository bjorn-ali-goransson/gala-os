//! `cargo xtask feed`: the update feed (R8 step 4; ARCHITECTURE "The update
//! feed"), TUF metadata over content-addressed files, written to a
//! directory and uploaded from it to object storage:
//! - `publish <release dir> <feed>`: a release of every machine's tree,
//!   `<release dir>/<arch>` for each of `tuf::arch::ARCHITECTURES`, each
//!   file under its machine's directory (and x86-64's at their own paths
//!   as well, for the updaters from before: `tuf::arch`), numbered by the
//!   trees' signed manifests, which must agree;
//! - `refresh <feed>`: snapshot and timestamp re-signed with nothing new
//!   (on a schedule, so clients tell a frozen feed from a quiet one), and
//!   targets re-signed when it nears its expiry;
//! - `renew-root <feed>`: root N+1 with the same keys and a fresh expiry;
//! - `check <feed> [--over <source>] [--root <trusted root.json>]`: the
//!   feed checked the way gala's client checks it (user/tuf's `update`),
//!   every file included, then what each machine's updater takes of the
//!   release;
//! - `pull <source> <dir>`: the metadata a client follows, from a bucket's
//!   public URL (or a directory), verified, into an empty directory;
//! - `push <feed> <dest>`: what changed since the pull, to `s3://<bucket>`
//!   (the `aws` CLI) or a directory, in an order no client can be caught
//!   by: blobs, roots, targets, snapshot, timestamp last;
//! - `keygen`: a fresh `GALA_FEED_KEYS` value;
//! - `release-keygen`: a fresh `GALA_RELEASE_KEY` value (the key release
//!   trees' manifests are signed with and kernels trust); `release-key
//!   <feed>`: the release key id the feed's latest release records.
//!
//! The keys come from `GALA_FEED_KEYS` (CI's secret: every role's Ed25519
//! seed, root included, ROADMAP R8), else test keys made on first use in
//! `target/trust/feed-*.seed`.

use crate::{Result, trust};
use ed25519_compact::{KeyPair, Seed};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use tuf::json::Value;
use tuf::update::MAX_METADATA;
use tuf::{Client, MetaFile, Release, RoleKeys, Target, Time};

const DAY: i64 = 86400;
/// How long each role's metadata stays valid. Timestamp and snapshot are
/// signed with online keys and re-signed by `refresh`; targets at every
/// release (and by `refresh` when it nears its expiry: a quiet main must
/// not freeze the feed). Root is short-lived too (ROADMAP R8: every key is
/// in CI for now, and a short root lets a later move of root offline reach
/// every client within weeks); CI re-signs it monthly (`renew-root`).
const ROOT_DAYS: i64 = 90;
const TARGETS_DAYS: i64 = 30;
const SNAPSHOT_DAYS: i64 = 7;
const TIMESTAMP_DAYS: i64 = 1;
/// `refresh` re-signs targets that expire within this many days.
const TARGETS_RENEW_DAYS: i64 = 15;
/// A root that expires within this many days is reported as a warning:
/// the monthly renewal has not run (it renews at ~30 of 90 days).
const ROOT_WARN_DAYS: i64 = 45;
/// Root keys and how many must sign root.
const ROOT_KEYS: usize = 3;
const ROOT_THRESHOLD: u64 = 2;

/// The environment variable (CI's secret) with every role's seed.
const KEYS_VAR: &str = "GALA_FEED_KEYS";
/// The roles' names in `GALA_FEED_KEYS`, in the order `Keys` holds them.
const KEY_ROLES: [&str; ROOT_KEYS + 3] =
    ["root-1", "root-2", "root-3", "targets", "snapshot", "timestamp"];
/// What `push` and `pull` keep beside the feed: each metadata file pulled
/// and its SHA-256 (not part of the feed; never uploaded).
const PULLED: &str = ".pulled";

pub fn cli(args: &[String]) -> Result {
    let usage = "usage: cargo xtask feed publish <release dir: <arch>/ for each machine> <feed dir> [--release N] [--floor F]\n\
                 \x20      cargo xtask feed refresh <feed dir>\n\
                 \x20      cargo xtask feed renew-root <feed dir>\n\
                 \x20      cargo xtask feed check <feed> [--over <source>] [--root <trusted root.json>]\n\
                 \x20      cargo xtask feed pull <source> <empty dir>\n\
                 \x20      cargo xtask feed push <feed dir> <s3://bucket[/prefix] | dir>\n\
                 \x20      cargo xtask feed keygen > <file>   (or | gh secret set GALA_FEED_KEYS)\n\
                 \x20      cargo xtask feed release-keygen > <file>   (GALA_RELEASE_KEY)\n\
                 \x20      cargo xtask feed release-key <feed dir>   (the id the latest release records)\n\
                 (a source is a directory or an http(s) URL)";
    let pos: Vec<&str> = positional(args);
    let flag = |name: &str| -> Result<Option<u64>> {
        match args.iter().position(|a| a == name) {
            None => Ok(None),
            Some(i) => args
                .get(i + 1)
                .and_then(|v| v.parse().ok())
                .map(Some)
                .ok_or_else(|| format!("{name} takes a number")),
        }
    };
    let text_flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1));
    match pos.as_slice() {
        ["publish", files, feed] => publish(
            &keys()?,
            Path::new(files),
            Path::new(feed),
            flag("--release")?,
            flag("--floor")?,
            now(),
            Manifest::Checked,
        ),
        ["refresh", feed] => refresh(&keys()?, Path::new(feed), now()),
        ["renew-root", feed] => renew_root(&keys()?, Path::new(feed), now()),
        ["check", feed] => {
            let mut sources = vec![Source::new(feed)];
            sources.extend(text_flag("--over").map(|s| Source::new(s)));
            let report = check(&sources, text_flag("--root").map(Path::new), now())?;
            print!("{report}");
            Ok(())
        }
        ["pull", source, dir] => pull(&Source::new(source), Path::new(dir)),
        ["push", feed, dest] => push(Path::new(feed), &Dest::new(dest)),
        ["release-keygen"] => {
            let seed = urandom()?;
            let pair = KeyPair::try_from_seed(Seed::new(seed)).map_err(|e| e.to_string())?;
            let value = format!("release {}\n", tuf::hex(&seed));
            trust::parse_release_key(&value)?;
            eprintln!(
                "xtask: feed: release key id {:016x}; its seed is on standard output (nowhere \
                 else): {} (docs/WORKFLOW.md, \"The update feed\")",
                crate::manifest::key_id(&pair.pk),
                trust::RELEASE_KEY_VAR
            );
            print!("{value}");
            Ok(())
        }
        ["release-key", feed] => {
            // The release key id the feed's latest release records, or
            // `none` (an empty feed, or releases from before the key).
            match latest_release(Path::new(feed))?.and_then(|r| r.key) {
                Some(id) => println!("{id:016x}"),
                None => println!("none"),
            }
            Ok(())
        }
        ["keygen"] => {
            let (value, ids) = keygen(&mut urandom)?;
            eprint!("{ids}");
            eprintln!(
                "xtask: feed: a new {KEYS_VAR} value is on standard output (nowhere else): put it \
                 in the GitHub secret {KEYS_VAR} (docs/WORKFLOW.md, \"The update feed\")"
            );
            print!("{value}");
            Ok(())
        }
        _ => Err(usage.into()),
    }
}

/// The arguments that are not flags or flag values.
fn positional(args: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
        } else if a.starts_with("--") {
            skip = true;
        } else {
            out.push(a.as_str());
        }
    }
    out
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// One line of what the feed commands did: on standard error, and in the
/// GitHub Actions job summary when there is one.
fn report(line: &str) {
    eprintln!("xtask: feed: {line}");
    if cfg!(test) {
        return;
    }
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        use std::io::Write;
        let appended = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)
            .and_then(|mut f| writeln!(f, "- {line}"));
        if let Err(e) = appended {
            eprintln!("xtask: feed: writing the job summary {path:?}: {e}");
        }
    }
}

// ---- keys ----

struct Keys {
    root: Vec<KeyPair>,
    targets: KeyPair,
    snapshot: KeyPair,
    timestamp: KeyPair,
    /// Where they came from, for messages.
    source: &'static str,
}

impl Keys {
    /// Each role's key ids as root lists them.
    fn role_ids(&self) -> [(&'static str, BTreeSet<String>); 4] {
        let ids = |ks: &[&KeyPair]| -> BTreeSet<String> {
            ks.iter().map(|k| tuf::key_id(&k.pk)).collect()
        };
        [
            ("root", ids(&self.root.iter().collect::<Vec<_>>())),
            ("targets", ids(&[&self.targets])),
            ("snapshot", ids(&[&self.snapshot])),
            ("timestamp", ids(&[&self.timestamp])),
        ]
    }

    /// Root's `signed` part for version `version` over these keys.
    fn root_meta(&self, version: u64, expires: i64) -> Value {
        let root_pks: Vec<_> = self.root.iter().map(|k| k.pk).collect();
        tuf::root(
            version,
            expires,
            &[
                RoleKeys { name: "root", keys: &root_pks, threshold: ROOT_THRESHOLD },
                RoleKeys { name: "targets", keys: &[self.targets.pk], threshold: 1 },
                RoleKeys { name: "snapshot", keys: &[self.snapshot.pk], threshold: 1 },
                RoleKeys { name: "timestamp", keys: &[self.timestamp.pk], threshold: 1 },
            ],
        )
    }
}

/// The feed's keys: from `GALA_FEED_KEYS` when it is set (then never the
/// test keys), else the test keys.
fn keys() -> Result<Keys> {
    keys_from(std::env::var_os(KEYS_VAR))
}

fn keys_from(var: Option<OsString>) -> Result<Keys> {
    let Some(value) = var else {
        let root = (1..=ROOT_KEYS)
            .map(|n| trust::named_key(&format!("feed-root-{n}")))
            .collect::<Result<_>>()?;
        let k = Keys {
            root,
            targets: trust::named_key("feed-targets")?,
            snapshot: trust::named_key("feed-snapshot")?,
            timestamp: trust::named_key("feed-timestamp")?,
            source: "the test keys in target/trust",
        };
        report(&format!("keys: {} ({KEYS_VAR} is not set)", k.source));
        return Ok(k);
    };
    let text = value.into_string().map_err(|_| format!("{KEYS_VAR} is not UTF-8"))?;
    let k = parse_keys(&text)?;
    let ids: Vec<String> = k
        .role_ids()
        .iter()
        .map(|(role, ids)| {
            let short: Vec<&str> = ids.iter().map(|i| &i[..16]).collect();
            format!("{role} {}", short.join(" "))
        })
        .collect();
    report(&format!("keys: from {KEYS_VAR} (key ids {})", ids.join("; ")));
    Ok(k)
}

/// Parses `GALA_FEED_KEYS`: one `<role> <64 hex digits>` line per role
/// (KEY_ROLES), the hex being the role's Ed25519 seed; blank lines and
/// `#` comments allowed. No message shows the value or any part of it.
fn parse_keys(text: &str) -> Result<Keys> {
    if text.trim().is_empty() {
        return Err(format!(
            "{KEYS_VAR} is set but empty (a secret this job cannot see?); the test keys are \
             not used in its place"
        ));
    }
    let mut seeds: [Option<[u8; 32]>; KEY_ROLES.len()] = [None; KEY_ROLES.len()];
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut words = line.split_whitespace();
        let (Some(role), Some(seed), None) = (words.next(), words.next(), words.next()) else {
            return Err(format!(
                "{KEYS_VAR}: line {n} is not `<role> <64 hex digits>` (the line is not shown: \
                 it may hold a key)"
            ));
        };
        let Some(slot) = KEY_ROLES.iter().position(|r| *r == role) else {
            return Err(format!(
                "{KEYS_VAR}: line {n} names none of the roles {} (the line is not shown: it may \
                 hold a key)",
                KEY_ROLES.join(", ")
            ));
        };
        if seeds[slot].is_some() {
            return Err(format!("{KEYS_VAR}: role {role} is given twice (line {n})"));
        }
        let seed = tuf::unhex::<32>(seed).ok_or_else(|| {
            format!("{KEYS_VAR}: role {role}: its seed is not 64 hex digits (line {n}; not shown)")
        })?;
        seeds[slot] = Some(seed);
    }
    let missing: Vec<&str> =
        KEY_ROLES.iter().zip(&seeds).filter(|(_, s)| s.is_none()).map(|(r, _)| *r).collect();
    if !missing.is_empty() {
        return Err(format!("{KEYS_VAR}: no key for role {}", missing.join(", ")));
    }
    let mut pairs = Vec::new();
    for (role, seed) in KEY_ROLES.iter().zip(seeds.iter().flatten()) {
        if let Some(j) = seeds.iter().flatten().position(|s| s == seed)
            && KEY_ROLES[j] != *role
        {
            return Err(format!("{KEYS_VAR}: roles {} and {role} have the same key", KEY_ROLES[j]));
        }
        let pair = Seed::from_slice(seed)
            .and_then(KeyPair::try_from_seed)
            .map_err(|e| format!("{KEYS_VAR}: role {role}: {e}"))?;
        pairs.push(pair);
    }
    let mut it = pairs.into_iter();
    let mut next = || it.next().ok_or("KEY_ROLES and Keys differ");
    Ok(Keys {
        root: vec![next()?, next()?, next()?],
        targets: next()?,
        snapshot: next()?,
        timestamp: next()?,
        source: KEYS_VAR,
    })
}

/// 32 bytes from the system's random source.
fn urandom() -> Result<[u8; 32]> {
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| format!("reading /dev/urandom: {e}"))?;
    Ok(seed)
}

/// A new `GALA_FEED_KEYS` value (seeds from `random`) and, apart, each
/// role's public key id (what to tell the keys apart by later).
fn keygen(random: &mut dyn FnMut() -> Result<[u8; 32]>) -> Result<(String, String)> {
    let mut value = String::from(
        "# gala's update feed keys (cargo xtask feed keygen): <role> <Ed25519 seed>\n",
    );
    let mut ids = String::new();
    for role in KEY_ROLES {
        let seed = random()?;
        let pair = KeyPair::try_from_seed(Seed::new(seed)).map_err(|e| e.to_string())?;
        value += &format!("{role} {}\n", tuf::hex(&seed));
        ids += &format!("xtask: feed: {role}: key id {}\n", tuf::key_id(&pair.pk));
    }
    // What is printed must be what the feed commands take.
    parse_keys(&value)?;
    Ok((value, ids))
}

/// Refuses to sign a feed whose latest root lists other keys than `k`
/// (the wrong secret, or test keys against a real feed): what it signed
/// would be refused by every client.
fn check_keys(feed: &Path, c: &Client, k: &Keys) -> Result {
    let path = feed.join(format!("{}.root.json", c.root.version));
    let v = tuf::json::parse(&read(&path)?)
        .map_err(|e| format!("{}: not JSON ({e:?})", path.display()))?;
    for (role, ours) in k.role_ids() {
        let theirs: BTreeSet<String> = v
            .get("signed")
            .and_then(|s| s.get("roles"))
            .and_then(|r| r.get(role))
            .and_then(|r| r.get("keyids"))
            .and_then(Value::as_array)
            .unwrap_or_default()
            .iter()
            .filter_map(|id| id.as_str().map(String::from))
            .collect();
        if theirs != ours {
            let short = |s: &BTreeSet<String>| {
                s.iter().map(|i| i.get(..16).unwrap_or(i)).collect::<Vec<_>>().join(" ")
            };
            return Err(format!(
                "{}: root {} lists other {role} keys ({}) than {} ({}): the wrong keys for this \
                 feed; nothing signed",
                path.display(),
                c.root.version,
                short(&theirs),
                k.source,
                short(&ours),
            ));
        }
    }
    Ok(())
}

// ---- the feed's directory ----

fn read(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))
}

/// Writes `bytes` to `path` whole: a reader (or an upload of the
/// directory) never sees half a file.
fn write(path: &Path, bytes: &[u8]) -> Result {
    let tmp = path.with_extension("partial");
    fs::write(&tmp, bytes).map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("renaming {}: {e}", tmp.display()))
}

/// The feed's trusted state, as a client that starts from its first root
/// and takes every later one sees it (from the feed's own files, so
/// expiry is not checked: a feed being refreshed may have expired).
fn current(feed: &Path) -> Result<Option<Client>> {
    let first = feed.join("1.root.json");
    if !first.exists() {
        return Ok(None);
    }
    let mut c = Client::new(&read(&first)?).map_err(|r| format!("{}: {r}", first.display()))?;
    roots(feed, &mut c)?;
    let ts = feed.join("timestamp.json");
    if ts.exists() {
        c.update_timestamp(&read(&ts)?, None).map_err(|r| format!("{}: {r}", ts.display()))?;
        let v = c.timestamp.as_ref().map_or(0, |t| t.snapshot.version);
        let snap = feed.join(format!("{v}.snapshot.json"));
        c.update_snapshot(&read(&snap)?, None).map_err(|r| format!("{}: {r}", snap.display()))?;
        let v = c.snapshot.as_ref().map_or(0, |s| s.targets.version);
        let targets = feed.join(format!("{v}.targets.json"));
        c.update_targets(&read(&targets)?, None)
            .map_err(|r| format!("{}: {r}", targets.display()))?;
    }
    Ok(Some(c))
}

/// Takes `<N>.root.json` for every N after the trusted root's.
fn roots(feed: &Path, c: &mut Client) -> Result {
    loop {
        let next = feed.join(format!("{}.root.json", c.root.version + 1));
        if !next.exists() {
            return Ok(());
        }
        c.update_root(&read(&next)?).map_err(|r| format!("{}: {r}", next.display()))?;
    }
}

/// Every file under `dir`, by its path relative to it (`/`-separated),
/// sorted.
fn files(dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).map_err(|e| format!("reading {}: {e}", d.display()))? {
            let p = e.map_err(|e| e.to_string())?.path();
            if p.is_dir() {
                todo.push(p);
            } else {
                let rel = p.strip_prefix(dir).map_err(|e| e.to_string())?;
                let name = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push((name, p));
            }
        }
    }
    out.sort();
    Ok(out)
}

/// The feed's state in one line: release, each role's version and expiry,
/// and a warning when root nears its expiry (the monthly renewal did not
/// run).
fn status(feed: &Path, now: i64) -> Result {
    let Some(c) = current(feed)? else { return Ok(()) };
    let mut line = format!("root {} (expires {})", c.root.version, Time(c.root.expires));
    if let (Some(t), Some(s), Some(ts)) = (&c.targets, &c.snapshot, &c.timestamp) {
        let machines = if t.architectures.is_empty() {
            String::from("x86_64's alone, from before per-architecture releases")
        } else {
            t.architectures.join(" and ")
        };
        line = format!(
            "release {} (floor {}) for {machines}, {} files: targets {} (expires {}), snapshot {} \
             (expires {}), timestamp {} (expires {}), {line}",
            t.release.number,
            t.release.floor,
            t.files.len(),
            t.version,
            Time(t.expires),
            s.version,
            Time(s.expires),
            ts.version,
            Time(ts.expires),
        );
    }
    report(&line);
    let left = (c.root.expires - now) / DAY;
    if left < ROOT_WARN_DAYS {
        let warning = format!(
            "warning: root {} expires in {left} days ({}); renew-root runs monthly: has it \
             stopped?",
            c.root.version,
            Time(c.root.expires)
        );
        report(&warning);
        if std::env::var_os("GITHUB_ACTIONS").is_some() && !cfg!(test) {
            println!("::warning::{warning}");
        }
    }
    Ok(())
}

/// Signs and writes snapshot and timestamp over `targets`; timestamp
/// last, as a client reads it first.
fn sign_snapshot_and_timestamp(
    feed: &Path,
    k: &Keys,
    old: Option<&Client>,
    targets: MetaFile,
    now: i64,
) -> Result {
    let snap_v = old.and_then(|c| c.snapshot.as_ref()).map_or(0, |s| s.version) + 1;
    let snap =
        tuf::sign(&tuf::snapshot(snap_v, now + SNAPSHOT_DAYS * DAY, &targets), &[&k.snapshot]);
    write(&feed.join(format!("{snap_v}.snapshot.json")), &snap)?;
    let ts_v = old.and_then(|c| c.timestamp.as_ref()).map_or(0, |t| t.version) + 1;
    let ts = tuf::sign(
        &tuf::timestamp(ts_v, now + TIMESTAMP_DAYS * DAY, &MetaFile::of(snap_v, &snap)),
        &[&k.timestamp],
    );
    write(&feed.join("timestamp.json"), &ts)?;
    report(&format!(
        "signed snapshot {snap_v} (over targets {}), timestamp {ts_v}",
        targets.version
    ));
    Ok(())
}

// ---- the commands ----

/// Whether `publish` checks the tree's signed manifest (`signed_release`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Manifest {
    /// `feed publish`: a tree's manifest must verify with the release key
    /// and follow the previous release; its numbers are the release's.
    Checked,
    /// As `Checked`, but a release may lack a machine's tree: the
    /// scenarios' release that has no files for the machine that asks
    /// (`publish_test_release`).
    CheckedLacking,
    /// A test feed that serves what a feed holder could serve: a manifest
    /// signed by another key or numbered otherwise (`update_feeds`), or
    /// no real manifest at all (this module's tests).
    Unchecked,
}

fn publish(
    k: &Keys,
    files_dir: &Path,
    feed: &Path,
    release: Option<u64>,
    floor: Option<u64>,
    now: i64,
    manifest: Manifest,
) -> Result {
    fs::create_dir_all(feed.join("blobs/sha256"))
        .map_err(|e| format!("creating {}: {e}", feed.display()))?;
    let old = current(feed)?;
    match &old {
        Some(c) => check_keys(feed, c, k)?,
        None => {
            let signed = k.root_meta(1, now + ROOT_DAYS * DAY);
            let all: Vec<&KeyPair> = k.root.iter().collect();
            write(&feed.join("1.root.json"), &tuf::sign(&signed, &all))?;
            report(&format!(
                "a new feed: root 1 ({ROOT_THRESHOLD} of {ROOT_KEYS} root keys, {})",
                k.source
            ));
        }
    }
    let prev = old.as_ref().and_then(|c| c.targets.as_ref());
    let trees = trees_of(files_dir)?;
    if manifest != Manifest::Unchecked {
        // A release carries every machine's tree (the owner: one release
        // number, one signing step, one rollback floor for both).
        let Some(trees) = &trees else {
            return Err(format!(
                "{}: one tree, but a release is one tree per machine ({}; `cargo xtask \
                 release-tree {}/<arch> --arch <arch>` makes each)",
                files_dir.display(),
                tuf::arch::ARCHITECTURES.map(|a| format!("{}/{a}", files_dir.display())).join(", "),
                files_dir.display()
            ));
        };
        for arch in tuf::arch::ARCHITECTURES {
            if manifest == Manifest::Checked && !trees.iter().any(|(a, _)| a == arch) {
                return Err(format!(
                    "{}: no {arch} tree: every release carries every machine's ({})",
                    files_dir.display(),
                    tuf::arch::ARCHITECTURES.join(", ")
                ));
            }
        }
    }
    // A release tree's signed manifest says which release it is: the feed
    // takes its number, floor and key rather than counting on its own, so
    // the targets and the manifest the kernels check never disagree. Each
    // machine's tree has its own manifest; they must all say the same.
    let signed = match (manifest, &trees) {
        (Manifest::Unchecked, _) => None,
        (_, None) => signed_release(files_dir, prev.map(|t| t.release))?,
        (_, Some(trees)) => {
            let mut first: Option<(String, Release)> = None;
            for (arch, dir) in trees {
                let Some(r) = signed_release(dir, prev.map(|t| t.release))? else {
                    return Err(format!(
                        "{}: no {MANIFEST}: {arch}'s tree is not a release tree",
                        dir.display()
                    ));
                };
                match &first {
                    None => first = Some((arch.clone(), r)),
                    Some((a, f)) if *f != r => {
                        return Err(format!(
                            "{arch}'s tree is release {} (floor {}, key {:016x}) but {a}'s is \
                             release {} (floor {}, key {:016x}): one release carries the same \
                             number, floor and key for every machine (build both against the \
                             same feed)",
                            r.number,
                            r.floor,
                            r.key.unwrap_or(0),
                            f.number,
                            f.floor,
                            f.key.unwrap_or(0)
                        ));
                    }
                    Some(_) => {}
                }
            }
            first.map(|(_, r)| r)
        }
    };
    if let Some(s) = &signed {
        for (flag, given, signed) in [("--release", release, s.number), ("--floor", floor, s.floor)]
        {
            if let Some(given) = given
                && given != signed
            {
                return Err(format!(
                    "{flag} {given}, but the tree's manifest says {signed}: rebuild the tree as \
                     release {given} (cargo xtask release-tree --feed)"
                ));
            }
        }
    }
    let number =
        signed.map(|s| s.number).or(release).unwrap_or(prev.map_or(1, |t| t.release.number + 1));
    let floor = signed.map(|s| s.floor).or(floor).unwrap_or(prev.map_or(1, |t| t.release.floor));
    if let Some(p) = prev
        && (number <= p.release.number || floor < p.release.floor)
    {
        return Err(format!(
            "release {number} (floor {floor}) does not follow release {} (floor {})",
            p.release.number, p.release.floor
        ));
    }
    let mut new_blobs = 0;
    let mut bytes_total = 0u64;
    // Each file kept as a blob (by content: the same file in two trees,
    // or in two releases, is one blob).
    let mut tree_targets = |dir: &Path| -> Result<Vec<(String, Target)>> {
        let mut list = Vec::new();
        for (name, path) in files(dir)? {
            let bytes = read(&path)?;
            let t = Target::of(&bytes);
            bytes_total += t.length;
            let blob = feed.join(t.blob_path());
            // Blobs are not pulled (content-addressed, they never change):
            // one absent here is written, and `push` uploads only those
            // the bucket lacks.
            match fs::read(&blob) {
                // Content-addressed: one already there must be these bytes.
                Ok(have) if Target::of(&have) == t => {}
                Ok(_) => {
                    return Err(format!(
                        "{}: not the file its name is the digest of",
                        blob.display()
                    ));
                }
                Err(_) => {
                    write(&blob, &bytes)?;
                    new_blobs += 1;
                }
            }
            list.push((name, t));
        }
        if list.is_empty() {
            return Err(format!("{}: no files: an empty release is refused", dir.display()));
        }
        Ok(list)
    };
    let (architectures, list, machines) = match &trees {
        None => (Vec::new(), tree_targets(files_dir)?, String::from("one tree, x86_64's layout")),
        Some(trees) => {
            let mut each = Vec::new();
            let mut said = Vec::new();
            for (arch, dir) in trees {
                let list = tree_targets(dir)?;
                said.push(format!("{arch} {} files", list.len()));
                each.push((arch.as_str(), list));
            }
            let (arches, list) = tuf::arch::listing(&each);
            (arches, list, said.join(", "))
        }
    };
    let refs: Vec<(&str, Target)> = list.iter().map(|(n, t)| (n.as_str(), t.clone())).collect();
    let arch_refs: Vec<&str> = architectures.iter().map(String::as_str).collect();
    let targets_v = prev.map_or(0, |t| t.version) + 1;
    let release = Release { number, floor, key: signed.and_then(|s| s.key) };
    let targets = tuf::sign(
        &tuf::targets_of(targets_v, now + TARGETS_DAYS * DAY, release, &arch_refs, &refs),
        &[&k.targets],
    );
    write(&feed.join(format!("{targets_v}.targets.json")), &targets)?;
    report(&format!(
        "release {number} (floor {floor}) as targets {targets_v}: {} files ({machines}), \
         {bytes_total} bytes, {new_blobs} blobs not in {} before",
        list.len(),
        feed.display()
    ));
    sign_snapshot_and_timestamp(feed, k, old.as_ref(), MetaFile::of(targets_v, &targets), now)?;
    status(feed, now)
}

/// Where a release tree keeps its signed manifest.
const MANIFEST: &str = "boot/gala.manifest";

/// The machines' trees of a release directory (`<dir>/<arch>`, every
/// entry of it an architecture's directory: `tuf::arch::ARCHITECTURES`),
/// sorted; None for a directory that is one tree itself (a release laid
/// out as before per-architecture releases: test feeds only, `publish`
/// refuses one in `feed publish`).
fn trees_of(dir: &Path) -> Result<Option<Vec<(String, PathBuf)>>> {
    let mut trees = Vec::new();
    let mut other = Vec::new();
    for e in fs::read_dir(dir).map_err(|e| format!("reading {}: {e}", dir.display()))? {
        let e = e.map_err(|e| e.to_string())?;
        let name = e.file_name().to_string_lossy().into_owned();
        if tuf::arch::ARCHITECTURES.contains(&name.as_str()) && e.path().is_dir() {
            trees.push((name, e.path()));
        } else {
            other.push(name);
        }
    }
    trees.sort();
    other.sort();
    match (trees.is_empty(), other.is_empty()) {
        (true, _) => Ok(None),
        (false, true) => Ok(Some(trees)),
        (false, false) => Err(format!(
            "{}: {} beside the machines' trees ({}): a release directory holds one tree per \
             machine and nothing else",
            dir.display(),
            other.join(", "),
            trees.iter().map(|(a, _)| a.as_str()).collect::<Vec<_>>().join(", ")
        )),
    }
}

/// The release `files_dir`'s signed manifest says it is (None: the tree
/// has none, as the feed tests' trees). The manifest must verify with the
/// release key (`trust::release_key`: CI's `GALA_RELEASE_KEY`, else the
/// test key), and be signed by the same key as the previous release
/// (`prev`, when its targets recorded one): the kernels of every release
/// out there trust that key, and a release signed with another is one
/// they would all refuse.
fn signed_release(files_dir: &Path, prev: Option<Release>) -> Result<Option<Release>> {
    let path = files_dir.join(MANIFEST);
    let Ok(bytes) = fs::read(&path) else { return Ok(None) };
    let (key, source) = trust::release_key()?;
    let m = crate::manifest::verify(&bytes, &key.pk).map_err(|e| {
        format!(
            "{}: refused with the release key from {source}: {e} (the tree was signed with \
             another key)",
            path.display()
        )
    })?;
    if let Some(Some(was)) = prev.map(|p| p.key)
        && was != m.key_id
    {
        return Err(format!(
            "{}: signed by key {:016x}, but release {} was signed by {was:016x}: every kernel \
             released so far trusts that key and would refuse this release (a lost release \
             key, or the wrong one: put the old one back)",
            path.display(),
            m.key_id,
            prev.map_or(0, |p| p.number)
        ));
    }
    report(&format!(
        "{MANIFEST}: release {} (floor {}) signed by key {:016x} ({source})",
        m.release, m.floor, m.key_id
    ));
    Ok(Some(Release { number: m.release, floor: m.floor, key: Some(m.key_id) }))
}

/// The release a feed's latest targets describe (None: an empty feed),
/// for `release-tree --feed` (the next release's number) and
/// `release-key` (the key id it records).
pub fn latest_release(feed: &Path) -> Result<Option<Release>> {
    Ok(current(feed)?.and_then(|c| c.targets.map(|t| t.release)))
}

/// The feed's latest root (`<N>.root.json`'s bytes; None: an empty
/// feed): what a release tree ships as the updater's trusted root.
pub fn latest_root(feed: &Path) -> Result<Option<Vec<u8>>> {
    let Some(c) = current(feed)? else { return Ok(None) };
    read(&feed.join(format!("{}.root.json", c.root.version))).map(Some)
}

/// The update scenarios' feeds (`update_refused_*`, user/update_test),
/// under `out`, each a directory xtask serve-page serves at
/// `http://10.0.2.100/<name>/`, all made at `now` with the test feed keys
/// (but `keys`) and the release key (`trust::release_key`), offering
/// release 4 (floor 3) to an image of release 3 (floor 3). Each release
/// carries every machine's tree (`tuf::arch`), `kernels` (machine, its
/// kernel: the image's own build for the image's machine) with each its
/// manifest. `out/update-root.json` is the root the image ships (their
/// first root: the same keys for all but `keys`).
///
/// - `good`: the sound release.
/// - `expired`: published three days ago: its timestamp has expired.
/// - `keys`: signed with other feed keys, which the shipped root does
///   not list.
/// - `tampered`: `good` with a byte of each kernel's blob changed.
/// - `ahead`: releases 2, 3 and 4: targets 3. `behind`: release 4 alone,
///   then refreshed three times: targets 1 under timestamp and snapshot
///   4, which a store that has taken `ahead` refuses as a rollback of
///   targets.
/// - `otherkey`: release 4 whose manifests are signed with another key.
/// - `floor`: targets release 4 over manifests of release 2 (floor 2),
///   signed with the release key: below the running release's floor.
pub fn update_feeds(out: &Path, kernels: &[(&str, &Path)], now: i64) -> Result {
    let _ = fs::remove_dir_all(out);
    let k = keys_from(None)?;
    // A release directory: each machine's tree of its kernel and manifest.
    let tree = |name: &str, release: u64, floor: u64, key: &KeyPair| -> Result<PathBuf> {
        let dir = out.join("trees").join(name);
        for (arch, kernel) in kernels {
            let t = dir.join(arch);
            fs::create_dir_all(t.join("boot")).map_err(|e| format!("{}: {e}", t.display()))?;
            fs::copy(kernel, t.join("boot/kernel"))
                .map_err(|e| format!("copying {}: {e}", kernel.display()))?;
            trust::release_manifest(&t, release, floor, key)?;
        }
        Ok(dir)
    };
    let (release_key, _) = trust::release_key()?;
    let good = tree("good", 4, 3, &release_key)?;
    let feed = |name: &str| out.join("feeds").join(name);
    let unchecked = Manifest::Unchecked;
    // As `feed publish` takes a release: every machine's tree, its
    // manifests verified with the release key, numbered alike.
    publish(&k, &good, &feed("good"), Some(4), Some(3), now, Manifest::Checked)?;
    publish(&k, &good, &feed("expired"), Some(4), Some(3), now - 3 * DAY, unchecked)?;
    let other = Keys {
        root: (1..=ROOT_KEYS)
            .map(|n| trust::named_key(&format!("feed-other-root-{n}")))
            .collect::<Result<_>>()?,
        targets: trust::named_key("feed-other-targets")?,
        snapshot: trust::named_key("feed-other-snapshot")?,
        timestamp: trust::named_key("feed-other-timestamp")?,
        source: "other test keys (update_feeds)",
    };
    publish(&other, &good, &feed("keys"), Some(4), Some(3), now, unchecked)?;
    publish(&k, &good, &feed("tampered"), Some(4), Some(3), now, unchecked)?;
    for (arch, _) in kernels {
        let kernel = read(&good.join(arch).join("boot/kernel"))?;
        let blob = feed("tampered").join(Target::of(&kernel).blob_path());
        let mut bytes = read(&blob)?;
        let at = bytes.len() / 2;
        bytes[at] ^= 1;
        write(&blob, &bytes)?;
    }
    for (n, f) in [(2, 2), (3, 3), (4, 3)] {
        publish(&k, &good, &feed("ahead"), Some(n), Some(f), now, unchecked)?;
    }
    publish(&k, &good, &feed("behind"), Some(4), Some(3), now, unchecked)?;
    for _ in 0..3 {
        refresh(&k, &feed("behind"), now)?;
    }
    let otherkey = tree("otherkey", 4, 3, &trust::named_key("other-signing")?)?;
    publish(&k, &otherkey, &feed("otherkey"), Some(4), Some(3), now, unchecked)?;
    let old = tree("floor", 2, 2, &release_key)?;
    publish(&k, &old, &feed("floor"), Some(4), Some(3), now, unchecked)?;
    fs::copy(feed("good").join("1.root.json"), out.join("update-root.json"))
        .map_err(|e| format!("the shipped root: {e}"))?;
    report(&format!("update scenario feeds in {}", out.display()));
    Ok(())
}

/// Publishes the release directory `files` (a tree per machine) into the
/// test feed `feed` (made with the test feed keys, whatever
/// `GALA_FEED_KEYS` holds), as `feed publish` does: numbered by its signed
/// manifests, which must verify with the release key and agree
/// (`signed_release`); with `every_machine` false a machine's tree may be
/// missing (a release lacking it). For the scenarios whose image is a
/// feed's release (`update_release_image`).
pub fn publish_test_release(files: &Path, feed: &Path, now: i64, every_machine: bool) -> Result {
    let manifest = if every_machine { Manifest::Checked } else { Manifest::CheckedLacking };
    publish(&keys_from(None)?, files, feed, None, None, now, manifest)
}

/// The feeds of the update scenarios on an installed disk (`update_installed`,
/// `update_waits`, `update_badfile`, `update_cut_<n>`), under `out`, made
/// at `now` with the test feed keys: `release` is a release directory
/// holding machine `arch`'s tree alone (`x86_64/`, or `aarch64/` for the
/// aarch64 twins), a whole release 4 (floor 4) sealed for an installed
/// disk (its manifest, page lists, list of other files, loaders), as an
/// image of release 3 takes it. Published as a release lacking the other
/// machine's tree, so the updater takes its files under `<arch>/`
/// (tuf::arch).
///
/// - `full`: that release.
/// - `badfile`: that release with a byte of one of its DLLs changed
///   after it was sealed: the feed signs the changed file, so only the
///   release's own manifest tells it is not the release's.
pub fn installed_feeds(out: &Path, release: &Path, arch: &str, now: i64) -> Result {
    let _ = fs::remove_dir_all(out);
    let k = keys_from(None)?;
    let feed = |name: &str| out.join("feeds").join(name);
    publish(&k, release, &feed("full"), Some(4), Some(4), now, Manifest::CheckedLacking)?;
    let bad = out.join("trees/badfile");
    fs::create_dir_all(out.join("trees")).map_err(|e| format!("{}: {e}", out.display()))?;
    let copied = Command::new("cp").arg("-a").arg(release).arg(&bad).status();
    if !copied.is_ok_and(|s| s.success()) {
        return Err(format!("copying {} to {}", release.display(), bad.display()));
    }
    let dll = bad.join(arch).join("boot/kernel32.dll");
    let mut bytes = read(&dll)?;
    let at = bytes.len() / 2;
    bytes[at] ^= 1;
    write(&dll, &bytes)?;
    publish(&k, &bad, &feed("badfile"), Some(4), Some(4), now, Manifest::Unchecked)?;
    let _ = fs::remove_dir_all(&bad);
    fs::copy(feed("full").join("1.root.json"), out.join("update-root.json"))
        .map_err(|e| format!("the shipped root: {e}"))?;
    report(&format!("installed-disk update feeds in {}", out.display()));
    Ok(())
}

fn refresh(k: &Keys, feed: &Path, now: i64) -> Result {
    let Some(c) = current(feed)? else {
        return Err(format!("{}: no feed (no 1.root.json)", feed.display()));
    };
    check_keys(feed, &c, k)?;
    let Some(t) = &c.targets else {
        return Err(format!("{}: nothing published yet", feed.display()));
    };
    let targets = if t.expires - now < TARGETS_RENEW_DAYS * DAY {
        // The same release, signed again as a new version: the feed stays
        // valid however long main is quiet.
        let v = t.version + 1;
        let files: Vec<(&str, Target)> =
            t.files.iter().map(|(n, t)| (n.as_str(), t.clone())).collect();
        let arches: Vec<&str> = t.architectures.iter().map(String::as_str).collect();
        let bytes = tuf::sign(
            &tuf::targets_of(v, now + TARGETS_DAYS * DAY, t.release, &arches, &files),
            &[&k.targets],
        );
        write(&feed.join(format!("{v}.targets.json")), &bytes)?;
        report(&format!(
            "targets {v}: release {} signed again (targets {} expires {}, within \
             {TARGETS_RENEW_DAYS} days)",
            t.release.number,
            t.version,
            Time(t.expires)
        ));
        MetaFile::of(v, &bytes)
    } else {
        let path = feed.join(format!("{}.targets.json", t.version));
        MetaFile::of(t.version, &read(&path)?)
    };
    sign_snapshot_and_timestamp(feed, k, Some(&c), targets, now)?;
    status(feed, now)
}

/// Root N+1: the same keys and thresholds, a fresh expiry, signed by all
/// root keys (a threshold of root N's and of its own, as a client
/// requires), then taken by a client at root N before it is kept.
fn renew_root(k: &Keys, feed: &Path, now: i64) -> Result {
    let Some(mut c) = current(feed)? else {
        return Err(format!("{}: no feed (no 1.root.json)", feed.display()));
    };
    check_keys(feed, &c, k)?;
    let (old, old_expires) = (c.root.version, c.root.expires);
    let v = old + 1;
    let all: Vec<&KeyPair> = k.root.iter().collect();
    let bytes = tuf::sign(&k.root_meta(v, now + ROOT_DAYS * DAY), &all);
    c.update_root(&bytes)
        .map_err(|r| format!("root {v} as a client at root {old} sees it: {r}"))?;
    write(&feed.join(format!("{v}.root.json")), &bytes)?;
    report(&format!(
        "root {v} (expires {}; root {old} expires {}), signed by all {ROOT_KEYS} root keys",
        Time(now + ROOT_DAYS * DAY),
        Time(old_expires)
    ));
    status(feed, now)
}

// ---- where the feed's files come from: a directory or a URL ----

/// A feed to read: a directory, or a bucket's public URL (read with curl).
#[derive(Clone, Debug)]
enum Source {
    Dir(PathBuf),
    Url(String),
}

impl Source {
    fn new(s: &str) -> Source {
        if s.starts_with("https://") || s.starts_with("http://") {
            Source::Url(s.trim_end_matches('/').to_string())
        } else {
            Source::Dir(PathBuf::from(s))
        }
    }

    /// The file at `path`, at most `max` + 1 bytes (a longer one is cut
    /// there, for the client to refuse); None if the feed has no such
    /// file; an error for anything else (unreachable, refused, HTTP 5xx):
    /// an absent file and a failed read must not look alike.
    fn get(&self, path: &str, max: u64) -> Result<Option<Vec<u8>>> {
        match self {
            Source::Dir(dir) => {
                let full = dir.join(path);
                let file = match fs::File::open(&full) {
                    Ok(f) => f,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(format!("reading {}: {e}", full.display())),
                };
                let mut bytes = Vec::new();
                file.take(max + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|e| format!("reading {}: {e}", full.display()))?;
                Ok(Some(bytes))
            }
            Source::Url(base) => http_get(&format!("{base}/{path}"), max),
        }
    }
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Source::Dir(d) => write!(f, "{}", d.display()),
            Source::Url(u) => f.write_str(u),
        }
    }
}

/// GET `url` with curl: Some on 200, None on 404, an error otherwise. At
/// most `max` + 1 bytes are kept.
fn http_get(url: &str, max: u64) -> Result<Option<Vec<u8>>> {
    let tmp = std::env::temp_dir().join(format!("gala-feed-{}", std::process::id()));
    fs::create_dir_all(&tmp).map_err(|e| format!("creating {}: {e}", tmp.display()))?;
    let out = tmp.join(url.rsplit('/').next().unwrap_or("file"));
    let _ = fs::remove_file(&out);
    let result = Command::new("curl")
        .args(["--silent", "--show-error", "--location", "--noproxy", "127.0.0.1,localhost"])
        .args(["--retry", "3", "--max-filesize"])
        .arg((max + 1).to_string())
        .arg("--output")
        .arg(&out)
        .args(["--write-out", "%{http_code}"])
        .arg(url)
        .output()
        .map_err(|e| format!("GET {url}: running curl: {e}"))?;
    let code = String::from_utf8_lossy(&result.stdout).trim().to_string();
    let got = match code.as_str() {
        "200" if result.status.success() => {
            let mut bytes = Vec::new();
            fs::File::open(&out)
                .and_then(|f| f.take(max + 1).read_to_end(&mut bytes))
                .map_err(|e| format!("GET {url}: reading {}: {e}", out.display()))?;
            Ok(Some(bytes))
        }
        "404" => Ok(None),
        _ => Err(format!(
            "GET {url}: HTTP {code}, curl {}: {}",
            result.status,
            String::from_utf8_lossy(&result.stderr).trim()
        )),
    };
    let _ = fs::remove_file(&out);
    got
}

/// Sources read in order (a directory over a bucket: the feed as it will
/// be once the directory is uploaded), as the client's remote. A failed
/// read is logged and kept for the error (the client sees a missing file).
struct Layered<'a> {
    sources: &'a [Source],
    errors: Vec<String>,
}

impl tuf::update::Remote for Layered<'_> {
    fn fetch(&mut self, path: &str, max: u64) -> Option<Vec<u8>> {
        for s in self.sources {
            match s.get(path, max) {
                Ok(Some(bytes)) => return Some(bytes),
                Ok(None) => {}
                Err(e) => {
                    eprintln!("xtask: feed: {e}");
                    self.errors.push(e);
                    return None;
                }
            }
        }
        None
    }
}

/// A client's store that starts empty (a machine that never updated).
#[derive(Default)]
struct MemStore {
    meta: BTreeMap<String, Vec<u8>>,
    blobs: BTreeSet<[u8; 32]>,
}

impl tuf::update::Store for MemStore {
    fn load(&self, role: &str) -> Option<Vec<u8>> {
        self.meta.get(role).cloned()
    }
    fn save(&mut self, role: &str, bytes: &[u8]) -> std::result::Result<(), String> {
        self.meta.insert(role.to_string(), bytes.to_vec());
        Ok(())
    }
    fn has_blob(&self, sha256: &[u8; 32]) -> bool {
        self.blobs.contains(sha256)
    }
    fn put_blob(&mut self, sha256: &[u8; 32], _bytes: &[u8]) -> std::result::Result<(), String> {
        self.blobs.insert(*sha256);
        Ok(())
    }
}

/// Checks a feed as gala's client does (`tuf::update::update`, the same
/// code) over `sources` (the first that has a file gives it), from `root`
/// (default: the feed's own first root) at time `now`, as a machine that
/// never updated: every file fetched and checked. A summary, or the first
/// refusal.
fn check(sources: &[Source], root: Option<&Path>, now: i64) -> Result<String> {
    let names: Vec<String> = sources.iter().map(Source::to_string).collect();
    let name = names.join(" over ");
    let mut remote = Layered { sources, errors: Vec::new() };
    let shipped = match root {
        Some(path) => read(path)?,
        None => tuf::update::Remote::fetch(&mut remote, "1.root.json", MAX_METADATA)
            .ok_or_else(|| format!("{name}: no 1.root.json ({})", remote.errors.join("; ")))?,
    };
    let mut log = String::new();
    let outcome =
        tuf::update::update(&mut remote, &mut MemStore::default(), &shipped, now, None, &mut |e| {
            log += &format!("  {e}\n");
        })
        .map_err(|e| {
            let errors: String =
                remote.errors.iter().map(|e| format!("  read error: {e}\n")).collect();
            format!("{name}: {e}\n{errors}{log}")
        })?;
    let [root, ts, snap, targets] = outcome.versions;
    let summary = format!(
        "checked {name} as a client: root {root}, timestamp {ts}, snapshot {snap}, targets \
         {targets}: release {} (floor {}), {} files, {} bytes, all match",
        outcome.release.number, outcome.release.floor, outcome.files, outcome.bytes,
    );
    report(&summary);
    let machines = machines(&outcome)
        .map_err(|e| format!("{name}: release {}: {e}", outcome.release.number))?;
    for line in &machines {
        report(line);
    }
    Ok(format!("{summary}\n{}{log}", machines.iter().map(|l| format!("{l}\n")).collect::<String>()))
}

/// What each machine takes of the release `outcome` checked (every file
/// of it): a line per architecture (`tuf::arch::ARCHITECTURES`), each its
/// files as its updater selects them, or why it has none. The layout is
/// checked first (`tuf::arch::check`: every file under a listed
/// machine's directory, x86-64's again at their own paths for the
/// updaters from before), and every machine the release lists must have
/// the two files its updater stages (`boot/gala.manifest`,
/// `boot/kernel`). A release from before per-architecture releases is
/// x86-64's alone, as those updaters read it.
fn machines(outcome: &tuf::update::Outcome) -> Result<Vec<String>> {
    let t = tuf::Targets {
        version: outcome.versions[3],
        expires: 0,
        release: outcome.release,
        architectures: outcome.architectures.clone(),
        files: outcome.targets.clone(),
    };
    tuf::arch::check(&t)?;
    let mut lines = Vec::new();
    for arch in tuf::arch::ARCHITECTURES {
        match tuf::arch::files(&t, arch) {
            Ok(f) => {
                if !t.architectures.is_empty() {
                    for needed in [MANIFEST, "boot/kernel"] {
                        if !f.files.contains_key(needed) {
                            return Err(format!(
                                "{arch}'s tree has no {needed}: its updater could not stage it"
                            ));
                        }
                    }
                }
                let at = if f.prefix.is_empty() {
                    String::from("at their paths in the tree")
                } else {
                    format!("under {}", f.prefix)
                };
                lines.push(format!(
                    "{arch}: {} files, {} bytes, {at}: what its updater takes",
                    f.files.len(),
                    f.bytes()
                ));
            }
            Err(e) => lines.push(format!("{arch}: none: {e}")),
        }
    }
    Ok(lines)
}

// ---- pull and push ----

/// Downloads the metadata a client follows from `src` into the empty
/// directory `dir`, each file verified as the client does (signatures,
/// versions, lengths and hashes; not expiry: an expired feed is what
/// `refresh` is for): every root, the timestamp, the snapshot it lists,
/// the targets that lists. Blobs are not downloaded (`publish` writes the
/// ones it needs). A source without `1.root.json` is an empty feed (the
/// first publish makes root 1). Records what it pulled for `push`.
fn pull(src: &Source, dir: &Path) -> Result {
    fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    if fs::read_dir(dir).map_err(|e| format!("reading {}: {e}", dir.display()))?.next().is_some() {
        return Err(format!("{}: not empty (pull writes into an empty directory)", dir.display()));
    }
    let mut pulled: Vec<(String, Vec<u8>)> = Vec::new();
    let mut keep = |name: String, bytes: Vec<u8>| -> Result {
        write(&dir.join(&name), &bytes)?;
        eprintln!("xtask: feed: pulled {name} ({} bytes)", bytes.len());
        pulled.push((name, bytes));
        Ok(())
    };
    let get = |name: &str, max: u64| -> Result<Option<Vec<u8>>> {
        src.get(name, max)?
            .map(|b| {
                if b.len() as u64 > max {
                    Err(format!("{src}/{name}: longer than {max} bytes"))
                } else {
                    Ok(b)
                }
            })
            .transpose()
    };
    let refused = |name: &str, r: tuf::Refusal| format!("{src}/{name}: refused: {r}");
    // Expiry is not checked; the hashes against the parent are.
    const ANY_TIME: Option<i64> = Some(i64::MIN);
    let done = 'pull: {
        let Some(first) = get("1.root.json", MAX_METADATA)? else {
            break 'pull format!("{src}: an empty feed (no 1.root.json): publish makes root 1");
        };
        let mut c = Client::new(&first).map_err(|r| refused("1.root.json", r))?;
        keep("1.root.json".into(), first)?;
        loop {
            let name = format!("{}.root.json", c.root.version + 1);
            let Some(bytes) = get(&name, MAX_METADATA)? else { break };
            c.update_root(&bytes).map_err(|r| refused(&name, r))?;
            keep(name, bytes)?;
        }
        let Some(ts) = get("timestamp.json", MAX_METADATA)? else {
            break 'pull format!("{src}: root {}, nothing published yet", c.root.version);
        };
        c.update_timestamp(&ts, ANY_TIME).map_err(|r| refused("timestamp.json", r))?;
        keep("timestamp.json".into(), ts)?;
        let listed = c.timestamp.as_ref().map(|t| t.snapshot).ok_or("no timestamp")?;
        let name = format!("{}.snapshot.json", listed.version);
        let bytes = get(&name, listed.length)?.ok_or(format!("{src}/{name}: not in the feed"))?;
        c.update_snapshot(&bytes, ANY_TIME).map_err(|r| refused(&name, r))?;
        keep(name, bytes)?;
        let listed = c.snapshot.as_ref().map(|s| s.targets).ok_or("no snapshot")?;
        let name = format!("{}.targets.json", listed.version);
        let bytes = get(&name, listed.length)?.ok_or(format!("{src}/{name}: not in the feed"))?;
        c.update_targets(&bytes, ANY_TIME).map_err(|r| refused(&name, r))?;
        keep(name, bytes)?;
        let t = c.targets.as_ref().ok_or("no targets")?;
        format!(
            "pulled {src}: root {}, timestamp {}, snapshot {}, targets {} (release {})",
            c.root.version,
            c.timestamp.as_ref().map_or(0, |t| t.version),
            c.snapshot.as_ref().map_or(0, |s| s.version),
            t.version,
            t.release.number
        )
    };
    let list: String = pulled
        .iter()
        .map(|(name, bytes)| format!("{name} {}\n", tuf::hex(&tuf::sha256::digest(bytes))))
        .collect();
    write(&dir.join(PULLED), list.as_bytes())?;
    report(&done);
    Ok(())
}

/// Where `push` uploads: a bucket (the `aws` CLI, its endpoint and
/// credentials from the environment) or a directory (a stand-in).
#[derive(Clone, Debug)]
enum Dest {
    S3 { bucket: String, prefix: String },
    Dir(PathBuf),
}

impl Dest {
    fn new(s: &str) -> Dest {
        match s.strip_prefix("s3://") {
            Some(rest) => {
                let (bucket, prefix) = rest.split_once('/').unwrap_or((rest, ""));
                let prefix = prefix.trim_matches('/');
                let prefix = if prefix.is_empty() { String::new() } else { format!("{prefix}/") };
                Dest::S3 { bucket: bucket.to_string(), prefix }
            }
            None => Dest::Dir(PathBuf::from(s)),
        }
    }
}

impl std::fmt::Display for Dest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Dest::S3 { bucket, prefix } => write!(f, "s3://{bucket}/{prefix}"),
            Dest::Dir(d) => write!(f, "{}", d.display()),
        }
    }
}

/// Cache headers: every file but timestamp.json is immutable (its name
/// is its version or its digest); timestamp.json is read fresh.
const IMMUTABLE: &str = "public, max-age=31536000, immutable";
const FRESH: &str = "no-cache";

fn aws(args: &[&str]) -> Result<String> {
    let out = Command::new("aws")
        .args(args)
        .output()
        .map_err(|e| format!("running aws {}: {e}", args.join(" ")))?;
    if !out.status.success() {
        return Err(format!(
            "aws {}: {}: {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The metadata files of a feed directory in upload order: roots, targets,
/// snapshots (each by version), timestamp last.
fn upload_order(names: &[String]) -> Result<Vec<String>> {
    let mut keyed = Vec::new();
    for name in names {
        let key = if name == "timestamp.json" {
            (3, 0)
        } else {
            let (v, role) = name
                .strip_suffix(".json")
                .and_then(|n| n.split_once('.'))
                .and_then(|(v, role)| Some((v.parse::<u64>().ok()?, role)))
                .ok_or_else(|| format!("{name}: not a file of the feed"))?;
            match role {
                "root" => (0, v),
                "targets" => (1, v),
                "snapshot" => (2, v),
                _ => return Err(format!("{name}: not a file of the feed")),
            }
        };
        keyed.push((key, name.clone()));
    }
    keyed.sort();
    Ok(keyed.into_iter().map(|(_, n)| n).collect())
}

/// Uploads what changed in `feed` since its `pull` to `dest`: the blobs
/// the destination lacks, then each new metadata file in upload_order
/// (timestamp last), so a client reading mid-upload only ever meets files
/// that name files already there. A published version (any file but
/// timestamp.json) is never overwritten: one the destination has already
/// stops the push (a feed pulled from elsewhere than it is pushed to, or
/// two runs at once).
fn push(feed: &Path, dest: &Dest) -> Result {
    let pulled_path = feed.join(PULLED);
    let pulled: BTreeMap<String, String> = fs::read_to_string(&pulled_path)
        .map_err(|e| {
            format!(
                "{}: {e} (push uploads what changed since `feed pull` into this directory)",
                pulled_path.display()
            )
        })?
        .lines()
        .filter_map(|l| l.split_once(' ').map(|(n, h)| (n.to_string(), h.to_string())))
        .collect();
    let mut blobs = Vec::new();
    let mut meta = Vec::new();
    for (name, path) in files(feed)? {
        if name == PULLED {
            continue;
        }
        if name.starts_with("blobs/") {
            blobs.push((name, path));
            continue;
        }
        let hash = tuf::hex(&tuf::sha256::digest(&read(&path)?));
        match pulled.get(&name) {
            Some(h) if *h == hash => {}
            Some(_) if name != "timestamp.json" => {
                return Err(format!(
                    "{name}: changed since it was pulled; a published version is never \
                     rewritten"
                ));
            }
            _ => meta.push(name),
        }
    }
    let meta = upload_order(&meta)?;
    let (mut new_blobs, mut had_blobs) = (0, 0);
    match dest {
        Dest::Dir(d) => {
            for (name, path) in &blobs {
                let to = d.join(name);
                let len = fs::metadata(path).map_err(|e| e.to_string())?.len();
                if fs::metadata(&to).is_ok_and(|m| m.len() == len) {
                    had_blobs += 1;
                    continue;
                }
                fs::create_dir_all(to.parent().unwrap_or(d)).map_err(|e| e.to_string())?;
                write(&to, &read(path)?)?;
                new_blobs += 1;
            }
            for name in &meta {
                let to = d.join(name);
                if name != "timestamp.json" && to.exists() {
                    return Err(format!(
                        "{}: there already; a published version is never rewritten",
                        to.display()
                    ));
                }
                write(&to, &read(&feed.join(name))?)?;
                eprintln!("xtask: feed: pushed {name} to {dest}");
            }
        }
        Dest::S3 { bucket, prefix } => {
            if !blobs.is_empty() {
                // Content-addressed: a blob of the same name and size in
                // the bucket is this one (`--size-only`).
                let out = aws(&[
                    "s3",
                    "sync",
                    &feed.join("blobs").to_string_lossy(),
                    &format!("s3://{bucket}/{prefix}blobs"),
                    "--size-only",
                    "--no-progress",
                    "--cache-control",
                    IMMUTABLE,
                    "--content-type",
                    "application/octet-stream",
                ])?;
                for line in out.lines() {
                    eprintln!("xtask: feed: {line}");
                }
                new_blobs = out.lines().filter(|l| l.starts_with("upload:")).count();
                had_blobs = blobs.len() - new_blobs;
            }
            for name in &meta {
                let key = format!("{prefix}{name}");
                let fresh = name == "timestamp.json";
                if !fresh && s3_exists(bucket, &key)? {
                    return Err(format!(
                        "s3://{bucket}/{key}: there already; a published version is never \
                         rewritten (was the feed pulled from this bucket's public URL?)"
                    ));
                }
                aws(&[
                    "s3",
                    "cp",
                    &feed.join(name).to_string_lossy(),
                    &format!("s3://{bucket}/{key}"),
                    "--no-progress",
                    "--cache-control",
                    if fresh { FRESH } else { IMMUTABLE },
                    "--content-type",
                    "application/json",
                ])?;
                eprintln!("xtask: feed: pushed {name} to s3://{bucket}/{key}");
            }
        }
    }
    report(&format!(
        "pushed to {dest}: {new_blobs} new blobs ({had_blobs} there already), then {}",
        if meta.is_empty() { "no metadata".to_string() } else { meta.join(", ") }
    ));
    Ok(())
}

/// Whether the bucket has `key` (HEAD): an error for anything but found
/// or not found.
fn s3_exists(bucket: &str, key: &str) -> Result<bool> {
    match aws(&["s3api", "head-object", "--bucket", bucket, "--key", key]) {
        Ok(_) => Ok(true),
        Err(e) if e.contains("Not Found") || e.contains("(404)") => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target_dir;

    fn scratch(name: &str) -> PathBuf {
        let d = target_dir().join("feed-tests").join(name);
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("files/boot")).unwrap();
        d
    }

    const NOW: i64 = 1_800_000_000;

    /// A GALA_FEED_KEYS value with fixed seeds (`tag` tells sets apart).
    fn keys_text(tag: u8) -> String {
        KEY_ROLES
            .iter()
            .enumerate()
            .map(|(i, r)| format!("{r} {}\n", tuf::hex(&[tag * 16 + i as u8; 32])))
            .collect()
    }

    fn test_keys(tag: u8) -> Keys {
        parse_keys(&keys_text(tag)).unwrap()
    }

    /// Writes a release directory under `files`: each machine's tree of a
    /// kernel (`<tag> <arch>`), a library both share and a manifest of
    /// release `n` (floor `floor`) signed with `key`.
    fn release_dir(files: &Path, arches: &[&str], tag: &str, n: u64, floor: u64, key: &KeyPair) {
        let _ = fs::remove_dir_all(files);
        for arch in arches {
            let t = files.join(arch);
            fs::create_dir_all(t.join("boot")).unwrap();
            fs::write(t.join("boot/kernel"), format!("{tag} {arch}")).unwrap();
            fs::write(t.join("boot/lib.dll"), b"a library both have").unwrap();
            trust::release_manifest(&t, n, floor, key).unwrap();
        }
    }

    #[test]
    fn a_release_is_numbered_by_its_signed_manifests() {
        let k = test_keys(1);
        let d = scratch("signed");
        let (files, feed) = (d.join("files"), d.join("feed"));
        let both = ["x86_64", "aarch64"];
        let (key, _) = trust::release_key().unwrap();
        release_dir(&files, &both, "kernel 7", 7, 5, &key);
        publish(&k, &files, &feed, None, None, NOW, Manifest::Checked).unwrap();
        let r = latest_release(&feed).unwrap().unwrap();
        assert_eq!((r.number, r.floor), (7, 5));
        assert_eq!(r.key, Some(crate::manifest::key_id(&key.pk)));
        // Flags that disagree with the manifests are refused.
        release_dir(&files, &both, "kernel 8", 8, 5, &key);
        let e = publish(&k, &files, &feed, Some(9), None, NOW, Manifest::Checked).unwrap_err();
        assert!(e.contains("--release 9, but the tree's manifest says 8"), "{e}");
        // A manifest signed with another key: refused, whatever it says.
        let other = trust::named_key("feed-test-other-signing").unwrap();
        trust::release_manifest(&files.join("aarch64"), 8, 5, &other).unwrap();
        let e = publish(&k, &files, &feed, None, None, NOW, Manifest::Checked).unwrap_err();
        assert!(e.contains("refused with the release key"), "{e}");
        // Two machines' trees of two releases: refused.
        trust::release_manifest(&files.join("aarch64"), 9, 5, &key).unwrap();
        let e = publish(&k, &files, &feed, None, None, NOW, Manifest::Checked).unwrap_err();
        assert!(
            e.contains("x86_64's tree is release 8") && e.contains("aarch64's is release 9"),
            "{e}"
        );
        // A release that does not follow is refused.
        release_dir(&files, &both, "kernel 7", 7, 5, &key);
        let e = publish(&k, &files, &feed, None, None, NOW, Manifest::Checked).unwrap_err();
        assert!(e.contains("does not follow release 7"), "{e}");
        // A release without a machine's tree, or one tree laid out as
        // before, or anything beside the trees: refused by `feed publish`.
        release_dir(&files, &["x86_64"], "kernel 8", 8, 5, &key);
        let e = publish(&k, &files, &feed, None, None, NOW, Manifest::Checked).unwrap_err();
        assert!(e.contains("no aarch64 tree: every release carries every machine's"), "{e}");
        let e = publish(&k, &files.join("x86_64"), &feed, None, None, NOW, Manifest::Checked)
            .unwrap_err();
        assert!(e.contains("one tree, but a release is one tree per machine"), "{e}");
        release_dir(&files, &both, "kernel 8", 8, 5, &key);
        fs::create_dir_all(files.join("x86_64.updater")).unwrap();
        let e = publish(&k, &files, &feed, None, None, NOW, Manifest::Checked).unwrap_err();
        assert!(e.contains("x86_64.updater beside the machines' trees"), "{e}");
        fs::remove_dir_all(files.join("x86_64.updater")).unwrap();
        publish(&k, &files, &feed, None, None, NOW, Manifest::Checked).unwrap();
        assert_eq!(latest_release(&feed).unwrap().unwrap().number, 8);
    }

    /// Both machines' trees in one release: each under its directory,
    /// x86-64's at their own paths too; the check reports each machine's
    /// files; an updater from before (every file, `boot/kernel` at its
    /// path) takes x86-64's; refresh keeps the machines.
    #[test]
    fn one_release_carries_both_machines() {
        let k = test_keys(1);
        let d = scratch("both");
        let (files, feed) = (d.join("files"), d.join("feed"));
        let (key, _) = trust::release_key().unwrap();
        release_dir(&files, &["x86_64", "aarch64"], "kernel 3", 3, 3, &key);
        publish(&k, &files, &feed, None, None, NOW, Manifest::Checked).unwrap();
        let c = current(&feed).unwrap().unwrap();
        let t = c.targets.as_ref().unwrap();
        assert_eq!(t.architectures, ["aarch64", "x86_64"]);
        assert_eq!(t.files.len(), 9);
        let r = check(&[Source::Dir(feed.clone())], None, NOW).unwrap();
        assert!(r.contains("release 3 (floor 3), 9 files"), "{r}");
        assert!(r.contains("\nx86_64: 3 files, "), "{r}");
        assert!(r.contains("bytes, under x86_64/: what its updater takes"), "{r}");
        assert!(r.contains("\naarch64: 3 files, "), "{r}");
        // The blob of the library both have is one.
        assert_eq!(fs::read_dir(feed.join("blobs/sha256")).unwrap().count(), 5);
        // What an updater from before takes (every file; the kernel at
        // its path in the tree): x86-64's.
        let sources = [Source::Dir(feed.clone())];
        let root = read(&feed.join("1.root.json")).unwrap();
        let mut remote = Layered { sources: &sources, errors: Vec::new() };
        let o = tuf::update::update(
            &mut remote,
            &mut MemStore::default(),
            &root,
            NOW,
            None,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(o.targets["boot/kernel"], Target::of(b"kernel 3 x86_64"));
        assert_eq!(o.targets["boot/gala.manifest"], o.targets["x86_64/boot/gala.manifest"]);
        // Each machine's updater takes its own kernel.
        for arch in ["x86_64", "aarch64"] {
            let mut remote = Layered { sources: &sources, errors: Vec::new() };
            let o = tuf::update::update(
                &mut remote,
                &mut MemStore::default(),
                &root,
                NOW,
                Some(arch),
                &mut |_| {},
            )
            .unwrap();
            assert_eq!(o.targets["boot/kernel"], Target::of(format!("kernel 3 {arch}").as_bytes()));
            assert_eq!(o.files, 3);
        }
        // Targets signed again by refresh list the same machines.
        refresh(&k, &feed, NOW + 20 * DAY).unwrap();
        let c = current(&feed).unwrap().unwrap();
        assert_eq!(c.targets.as_ref().unwrap().version, 2);
        assert_eq!(c.targets.as_ref().unwrap().architectures, ["aarch64", "x86_64"]);
        // A release lacking aarch64 (a test feed's): checked, aarch64 has
        // none.
        release_dir(&files, &["x86_64"], "kernel 4", 4, 4, &key);
        publish(&k, &files, &feed, None, None, NOW + 20 * DAY, Manifest::CheckedLacking).unwrap();
        let r = check(&[Source::Dir(feed.clone())], None, NOW + 20 * DAY).unwrap();
        assert!(r.contains("aarch64: none: release 4 has no files for aarch64"), "{r}");
    }

    #[test]
    fn a_release_signed_by_another_key_than_its_predecessor_is_refused() {
        let prev = Release { number: 3, floor: 3, key: Some(0x1234) };
        let d = scratch("key-change");
        let files = d.join("files");
        fs::write(files.join("boot/kernel"), b"kernel").unwrap();
        let (key, _) = trust::release_key().unwrap();
        trust::release_manifest(&files, 4, 3, &key).unwrap();
        let e = signed_release(&files, Some(prev)).unwrap_err();
        assert!(e.contains("but release 3 was signed by 0000000000001234"), "{e}");
        // A feed from before the release key records none: taken.
        let r = signed_release(&files, Some(Release { key: None, ..prev })).unwrap().unwrap();
        assert_eq!(r.number, 4);
    }

    #[test]
    fn the_update_scenarios_feeds_are_refused_as_they_say() {
        let d = scratch("update-feeds");
        let (x64, arm) = (d.join("kernel"), d.join("kernel-aarch64"));
        fs::write(&x64, b"a kernel for the update scenarios").unwrap();
        fs::write(&arm, b"aarch64's kernel for the update scenarios").unwrap();
        let now = NOW;
        update_feeds(&d.join("out"), &[("x86_64", &x64), ("aarch64", &arm)], now).unwrap();
        let root = read(&d.join("out/update-root.json")).unwrap();
        let mut store = MemStore::default();
        let take = |store: &mut MemStore, name: &str| {
            let sources = [Source::Dir(d.join("out/feeds").join(name))];
            let mut remote = Layered { sources: &sources, errors: Vec::new() };
            tuf::update::update(&mut remote, store, &root, now, Some("x86_64"), &mut |_| {})
                .map(|o| (o.release, o.versions))
                .map_err(|e| e.to_string())
        };
        let (good, versions) = take(&mut MemStore::default(), "good").unwrap();
        assert_eq!((good.number, good.floor, versions), (4, 3, [1, 1, 1, 1]));
        assert!(good.key.is_some());
        let e = take(&mut MemStore::default(), "expired").unwrap_err();
        assert!(e.contains("timestamp: expired at"), "{e}");
        let e = take(&mut MemStore::default(), "keys").unwrap_err();
        assert!(e.contains("timestamp: 0 valid signatures of the 1"), "{e}");
        let e = take(&mut MemStore::default(), "tampered").unwrap_err();
        assert!(e.contains(": refused: x86_64/boot/kernel: SHA-256 "), "{e}");
        assert_eq!(take(&mut store, "ahead").unwrap().1, [1, 3, 3, 3]);
        let e = take(&mut store, "behind").unwrap_err();
        assert!(e.contains("targets: version 1 below the trusted 3: a rollback"), "{e}");
        // The kernel's refusals: sound feeds.
        for name in ["otherkey", "floor"] {
            assert_eq!(take(&mut MemStore::default(), name).unwrap().0.number, 4);
        }
        let m =
            |name: &str| read(&d.join("out/trees").join(name).join("x86_64/boot/gala.manifest"));
        let (key, _) = trust::release_key().unwrap();
        assert!(crate::manifest::verify(&m("otherkey").unwrap(), &key.pk).is_err());
        let floor = m("floor").unwrap();
        let floor = crate::manifest::verify(&floor, &key.pk).unwrap();
        assert_eq!((floor.release, floor.floor), (2, 2));
    }

    #[test]
    fn release_key_values() {
        let seed = "11".repeat(32);
        assert!(trust::parse_release_key(&format!("release {seed}\n")).is_ok());
        assert!(trust::parse_release_key(&format!("# the key\n{seed}\n")).is_ok());
        let e = trust::parse_release_key("  \n").unwrap_err();
        assert!(e.contains("set but empty"), "{e}");
        let e = trust::parse_release_key("release 1234").unwrap_err();
        assert!(e.contains("not 64 hex digits") && !e.contains("1234"), "{e}");
        let e = trust::parse_release_key(&format!("{seed} {seed}")).unwrap_err();
        assert!(!e.contains(&seed), "{e}");
    }

    #[test]
    fn publish_refresh_check() {
        let k = test_keys(1);
        let d = scratch("publish");
        let (files, feed) = (d.join("files"), d.join("feed"));
        let at = |s: &Path| vec![Source::Dir(s.to_path_buf())];
        fs::write(files.join("boot/kernel"), b"kernel 1").unwrap();
        fs::write(files.join("boot/gala.manifest"), b"manifest 1").unwrap();
        publish(&k, &files, &feed, None, None, NOW, Manifest::Unchecked).unwrap();
        let r = check(&at(&feed), None, NOW).unwrap();
        assert!(
            r.contains("root 1, timestamp 1, snapshot 1, targets 1: release 1 (floor 1), 2 files"),
            "{r}"
        );

        // A day later the timestamp has expired: a frozen feed...
        let later = NOW + 2 * DAY;
        let e = check(&at(&feed), None, later).unwrap_err();
        assert!(e.contains("timestamp.json: refused: timestamp: expired"), "{e}");
        // ...until refreshed.
        refresh(&k, &feed, later).unwrap();
        let r = check(&at(&feed), None, later).unwrap();
        assert!(r.contains("timestamp 2, snapshot 2, targets 1: release 1"), "{r}");

        // Release 2 shares the unchanged blob.
        fs::write(files.join("boot/kernel"), b"kernel 2").unwrap();
        publish(&k, &files, &feed, None, Some(2), later, Manifest::Unchecked).unwrap();
        let r = check(&at(&feed), None, later).unwrap();
        assert!(r.contains("targets 2: release 2 (floor 2)"), "{r}");
        assert_eq!(fs::read_dir(feed.join("blobs/sha256")).unwrap().count(), 3);
        // Releases only move forward.
        let e = publish(&k, &files, &feed, Some(2), None, later, Manifest::Unchecked).unwrap_err();
        assert!(e.contains("does not follow release 2"), "{e}");

        // Targets near their expiry are signed again by refresh (a quiet
        // main does not freeze the feed); the release stays.
        refresh(&k, &feed, later + 10 * DAY).unwrap();
        let r = check(&at(&feed), None, later + 10 * DAY).unwrap();
        assert!(r.contains("snapshot 4, targets 2: release 2"), "{r}");
        refresh(&k, &feed, later + 20 * DAY).unwrap();
        let r = check(&at(&feed), None, later + 20 * DAY).unwrap();
        assert!(r.contains("snapshot 5, targets 3: release 2 (floor 2)"), "{r}");
        // Past targets 2's expiry, the feed is still valid.
        let quiet = later + 35 * DAY;
        refresh(&k, &feed, quiet).unwrap();
        let r = check(&at(&feed), None, quiet).unwrap();
        assert!(r.contains("snapshot 6, targets 3: release 2"), "{r}");

        // A tampered blob.
        let blob = feed.join(Target::of(b"kernel 2").blob_path());
        fs::write(&blob, b"kernel X").unwrap();
        let e = check(&at(&feed), None, quiet).unwrap_err();
        assert!(e.contains("refused: boot/kernel: SHA-256"), "{e}");
    }

    #[test]
    fn keys_from_the_environment() {
        let k = keys_from(Some(keys_text(1).into())).unwrap();
        assert_eq!(k.source, KEYS_VAR);
        assert_eq!(k.targets.pk, test_keys(1).targets.pk);
        // Set but empty (a secret the job cannot see): never the test keys.
        let e = keys_from(Some("".into())).err().unwrap();
        assert!(e.contains("set but empty"), "{e}");

        // Each mistake named by role or line, the value never shown.
        let secret = "ab".repeat(32);
        let with = |line: &str| format!("{}{line}\n", keys_text(1));
        let without = |role: &str| -> String {
            keys_text(1)
                .lines()
                .filter(|l| !l.starts_with(role))
                .map(|l| l.to_string() + "\n")
                .collect()
        };
        for (text, expect) in [
            (without("targets"), "no key for role targets"),
            (without("root-2"), "no key for role root-2"),
            (with(&format!("rooot-1 {secret}")), "line 7 names none of the roles"),
            (with(&format!("{secret} targets")), "line 7 names none of the roles"),
            (with(&format!("snapshot {secret}")), "role snapshot is given twice"),
            (with(&format!("timestamp {secret} x")), "line 7 is not"),
            (
                format!("{}timestamp {}\n", without("timestamp"), &secret[..60]),
                "role timestamp: its seed is not 64 hex digits",
            ),
            (
                format!(
                    "{}timestamp {}\n",
                    without("timestamp"),
                    tuf::hex(&[16 + 3; 32]) // the targets seed
                ),
                "roles targets and timestamp have the same key",
            ),
        ] {
            let e = parse_keys(&text).err().unwrap();
            assert!(e.contains(expect), "{e}");
            assert!(!e.contains(&secret[..60]) && !e.contains(&tuf::hex(&[16; 32])), "{e}");
        }
        // Comments and blank lines are fine.
        parse_keys(&format!("# feed keys\n\n{}", keys_text(2))).unwrap();
    }

    #[test]
    fn keygen_makes_keys_the_feed_takes() {
        let mut n = 0u8;
        let (value, ids) = keygen(&mut || {
            n += 1;
            Ok([n; 32])
        })
        .unwrap();
        let k = parse_keys(&value).unwrap();
        assert_eq!(ids.lines().count(), KEY_ROLES.len());
        assert!(ids.contains(&format!("targets: key id {}", tuf::key_id(&k.targets.pk))), "{ids}");
        // The ids go to standard error, the seeds only to the value.
        assert!(!ids.contains(&tuf::hex(&[1; 32])));
        // Real seeds differ.
        let (a, _) = keygen(&mut urandom).unwrap();
        let (b, _) = keygen(&mut urandom).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn other_keys_refused() {
        let d = scratch("other-keys");
        let (files, feed) = (d.join("files"), d.join("feed"));
        fs::write(files.join("boot/kernel"), b"kernel 1").unwrap();
        publish(&test_keys(1), &files, &feed, None, None, NOW, Manifest::Unchecked).unwrap();
        let other = test_keys(2);
        for e in [
            refresh(&other, &feed, NOW).unwrap_err(),
            renew_root(&other, &feed, NOW).unwrap_err(),
            publish(&other, &files, &feed, None, None, NOW, Manifest::Unchecked).unwrap_err(),
        ] {
            assert!(e.contains("lists other root keys") && e.contains("nothing signed"), "{e}");
        }
        // Only targets differs.
        let mixed = parse_keys(&keys_text(1).replace(
            &format!("targets {}", tuf::hex(&[16 + 3; 32])),
            &format!("targets {}", tuf::hex(&[99; 32])),
        ))
        .unwrap();
        let e = refresh(&mixed, &feed, NOW).unwrap_err();
        assert!(e.contains("lists other targets keys"), "{e}");
    }

    #[test]
    fn renewed_root_followed() {
        let k = test_keys(1);
        let d = scratch("renew");
        let (files, feed) = (d.join("files"), d.join("feed"));
        let at = vec![Source::Dir(feed.clone())];
        fs::write(files.join("boot/kernel"), b"kernel 1").unwrap();
        publish(&k, &files, &feed, None, None, NOW, Manifest::Unchecked).unwrap();
        let root1 = feed.join("1.root.json");
        renew_root(&k, &feed, NOW + 30 * DAY).unwrap();
        refresh(&k, &feed, NOW + 30 * DAY).unwrap();
        // A client trusting root 1 (shipped in its image) takes root 2.
        let r = check(&at, Some(&root1), NOW + 30 * DAY).unwrap();
        assert!(r.contains("root 2 taken") && r.contains("root 2, timestamp 2"), "{r}");
        // After root 1's expiry it still follows the chain to root 2.
        let late = NOW + 100 * DAY;
        refresh(&k, &feed, late).unwrap();
        let r = check(&at, Some(&root1), late).unwrap();
        assert!(r.contains("root 2, timestamp 3"), "{r}");
        // Publish keeps going on root 2.
        fs::write(files.join("boot/kernel"), b"kernel 2").unwrap();
        publish(&k, &files, &feed, None, None, late, Manifest::Unchecked).unwrap();
        let r = check(&at, Some(&root1), late).unwrap();
        assert!(r.contains("root 2, timestamp 4, snapshot 4") && r.contains("release 2"), "{r}");
        // Past root 2's expiry (90 days after its renewal) a client stops.
        let e = check(&at, Some(&root1), NOW + 121 * DAY).unwrap_err();
        assert!(e.contains("root: expired"), "{e}");
    }

    #[test]
    fn upload_order_is_roots_targets_snapshot_timestamp() {
        let names: Vec<String> = [
            "timestamp.json",
            "3.snapshot.json",
            "10.root.json",
            "2.targets.json",
            "9.root.json",
            "3.targets.json",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            upload_order(&names).unwrap(),
            [
                "9.root.json",
                "10.root.json",
                "2.targets.json",
                "3.targets.json",
                "3.snapshot.json",
                "timestamp.json"
            ]
        );
        assert!(upload_order(&["x.partial".into()]).is_err());
    }

    /// The CI workflows' steps against a directory standing in for the
    /// bucket: each run starts from an empty directory, pulls, signs,
    /// checks the result over the bucket, pushes, checks the bucket.
    #[test]
    fn workflows_against_a_local_bucket() {
        let k = test_keys(3);
        let d = scratch("e2e");
        let bucket = d.join("bucket");
        fs::create_dir_all(&bucket).unwrap();
        let src = Source::Dir(bucket.clone());
        let mut run = 0;
        let mut step = |now: i64, op: &dyn Fn(&Path) -> Result| -> String {
            run += 1;
            let work = d.join(format!("run{run}"));
            pull(&src, &work).unwrap();
            op(&work).unwrap();
            check(&[Source::Dir(work.clone()), src.clone()], None, now).unwrap();
            push(&work, &Dest::Dir(bucket.clone())).unwrap();
            // Pushing the same run again would rewrite published files.
            let e = push(&work, &Dest::Dir(bucket.clone())).unwrap_err();
            assert!(e.contains("never rewritten"), "{e}");
            check(std::slice::from_ref(&src), None, now).unwrap()
        };
        let files = d.join("files");
        fs::write(files.join("boot/kernel"), b"kernel 1").unwrap();
        fs::write(files.join("boot/ntdll.dll"), b"ntdll 1").unwrap();
        // publish: an empty bucket gets root 1 and release 1.
        let r = step(NOW, &|w| publish(&k, &files, w, None, None, NOW, Manifest::Unchecked));
        assert!(r.contains("root 1, timestamp 1, snapshot 1, targets 1: release 1"), "{r}");
        // refresh, a day later.
        let t = NOW + 2 * DAY;
        let r = step(t, &|w| refresh(&k, w, t));
        assert!(r.contains("timestamp 2, snapshot 2, targets 1: release 1"), "{r}");
        // renew-root and refresh, a month later (targets signed again).
        let t = NOW + 31 * DAY;
        let r = step(t, &|w| renew_root(&k, w, t).and_then(|()| refresh(&k, w, t)));
        assert!(r.contains("root 2, timestamp 3, snapshot 3, targets 2: release 1"), "{r}");
        // publish on root 2 after root 1 expired: one changed file, one
        // new blob.
        let t = NOW + 95 * DAY;
        fs::write(files.join("boot/kernel"), b"kernel 2").unwrap();
        let r = step(t, &|w| publish(&k, &files, w, None, None, t, Manifest::Unchecked));
        assert!(r.contains("root 2, timestamp 4, snapshot 4, targets 3: release 2"), "{r}");
        assert_eq!(fs::read_dir(bucket.join("blobs/sha256")).unwrap().count(), 3);
        // Every version is kept in the bucket; only timestamp.json is one.
        for f in ["1.root.json", "2.root.json", "3.targets.json", "4.snapshot.json"] {
            assert!(bucket.join(f).exists(), "{f}");
        }
        // The first release of both machines over releases of one tree
        // (the live feed's move): x86-64's kernel is the same file, one
        // blob; aarch64's two are new.
        let both = d.join("both");
        for arch in ["x86_64", "aarch64"] {
            fs::create_dir_all(both.join(arch).join("boot")).unwrap();
            let kernel: &[u8] = if arch == "x86_64" { b"kernel 2" } else { b"kernel 2 arm" };
            fs::write(both.join(arch).join("boot/kernel"), kernel).unwrap();
            fs::write(both.join(arch).join("boot/ntdll.dll"), format!("ntdll {arch}")).unwrap();
            fs::write(both.join(arch).join(MANIFEST), format!("manifest {arch}")).unwrap();
        }
        let r = step(t, &|w| publish(&k, &both, w, None, None, t, Manifest::Unchecked));
        assert!(r.contains("targets 4: release 3 (floor 1), 9 files"), "{r}");
        assert!(r.contains("\naarch64: 3 files") && r.contains("\nx86_64: 3 files"), "{r}");
        assert_eq!(fs::read_dir(bucket.join("blobs/sha256")).unwrap().count(), 8);

        // A run that pulled from somewhere else (an empty feed) must not
        // overwrite the bucket's root 1.
        let elsewhere = d.join("elsewhere");
        let stray = d.join("stray");
        pull(&Source::Dir(elsewhere), &stray).unwrap();
        publish(&k, &files, &stray, None, None, t, Manifest::Unchecked).unwrap();
        let e = push(&stray, &Dest::Dir(bucket.clone())).unwrap_err();
        assert!(e.contains("1.root.json: there already"), "{e}");
        // Pull refuses a directory with something in it.
        let e = pull(&src, &stray).unwrap_err();
        assert!(e.contains("not empty"), "{e}");
    }

    /// A pull over HTTP (curl) from a server standing in for the bucket's
    /// public URL: 200 and 404 told apart, other answers an error.
    #[test]
    fn pull_and_check_over_http() {
        if Command::new("curl").arg("--version").output().is_err() {
            eprintln!("no curl: skipped");
            return;
        }
        let k = test_keys(4);
        let d = scratch("http");
        let (files, feed) = (d.join("files"), d.join("feed"));
        fs::write(files.join("boot/kernel"), b"kernel 1").unwrap();
        publish(&k, &files, &feed, None, None, NOW, Manifest::Unchecked).unwrap();
        let url = serve(feed.clone());
        let src = Source::new(&url);
        let work = d.join("work");
        pull(&src, &work).unwrap();
        assert!(work.join("1.root.json").exists() && work.join("1.targets.json").exists());
        assert!(!work.join("blobs").exists());
        let r = check(std::slice::from_ref(&src), None, NOW).unwrap();
        assert!(r.contains("release 1 (floor 1), 1 files"), "{r}");
        // A refreshed work directory over the URL: the blobs come from it.
        refresh(&k, &work, NOW + DAY).unwrap();
        let r = check(&[Source::Dir(work.clone()), src.clone()], None, NOW + DAY).unwrap();
        assert!(r.contains("timestamp 2"), "{r}");
        // Only 404 is an absent file; a 403 (a bucket not public) is an error.
        assert_eq!(src.get("nothing.json", 10).unwrap(), None);
        let e = src.get("fail", 10).unwrap_err();
        assert!(e.contains("HTTP 403"), "{e}");
    }

    /// Serves `dir` on 127.0.0.1 (a thread that lives as long as the test
    /// process); `fail` answers 403. Its base URL.
    fn serve(dir: PathBuf) -> String {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let mut reader = BufReader::new(&conn);
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    continue;
                }
                let path = line.split_whitespace().nth(1).unwrap_or("/").trim_start_matches('/');
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).map_or(true, |n| n == 0) || h == "\r\n" {
                        break;
                    }
                }
                let (status, body) = match (path, fs::read(dir.join(path))) {
                    ("fail", _) => ("403 Forbidden", Vec::new()),
                    (_, Ok(b)) => ("200 OK", b),
                    (_, Err(_)) => ("404 Not Found", Vec::new()),
                };
                let mut conn = &conn;
                let _ = write!(
                    conn,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = conn.write_all(&body);
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    #[test]
    fn positional_skips_flags() {
        let a: Vec<String> =
            ["publish", "--release", "3", "a", "b"].iter().map(|s| s.to_string()).collect();
        assert_eq!(positional(&a), ["publish", "a", "b"]);
    }
}
