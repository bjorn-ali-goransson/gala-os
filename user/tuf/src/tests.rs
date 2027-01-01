//! The client's checks against feeds made with this crate's writer: one
//! that passes, and each refusal the update scenarios rely on.

use super::*;
use alloc::vec;
use ed25519_compact::Seed;

const NOW: i64 = 1_800_000_000; // 2027-01-15
const DAY: i64 = 86400;

fn key(n: u8) -> KeyPair {
    KeyPair::from_seed(Seed::new([n; 32]))
}

/// The keys of a feed: three root keys (threshold 2), one each for the
/// other roles.
struct Keys {
    root: [KeyPair; 3],
    targets: KeyPair,
    snapshot: KeyPair,
    timestamp: KeyPair,
}

fn keys() -> Keys {
    Keys { root: [key(1), key(2), key(3)], targets: key(4), snapshot: key(5), timestamp: key(6) }
}

fn root_signed(k: &Keys, version: u64, expires: i64) -> Value {
    let root_pks: Vec<PublicKey> = k.root.iter().map(|k| k.pk).collect();
    root(
        version,
        expires,
        &[
            RoleKeys { name: "root", keys: &root_pks, threshold: 2 },
            RoleKeys { name: "targets", keys: &[k.targets.pk], threshold: 1 },
            RoleKeys { name: "snapshot", keys: &[k.snapshot.pk], threshold: 1 },
            RoleKeys { name: "timestamp", keys: &[k.timestamp.pk], threshold: 1 },
        ],
    )
}

/// One published state of a feed.
struct Feed {
    root: Vec<u8>,
    targets: Vec<u8>,
    snapshot: Vec<u8>,
    timestamp: Vec<u8>,
    blob: Vec<u8>,
}

/// A feed at `version` of every role, with one file, `boot/kernel`.
fn feed(k: &Keys, version: u64) -> Feed {
    let blob = vec![version as u8; 1000];
    let release = Release { number: version, floor: 1, key: None };
    let t = targets(version, NOW + 30 * DAY, release, &[("boot/kernel", Target::of(&blob))]);
    let targets = sign(&t, &[&k.targets]);
    let s = snapshot(version, NOW + 7 * DAY, &MetaFile::of(version, &targets));
    let snapshot = sign(&s, &[&k.snapshot]);
    let ts = timestamp(version, NOW + DAY, &MetaFile::of(version, &snapshot));
    let timestamp = sign(&ts, &[&k.timestamp]);
    let root = sign(&root_signed(k, 1, NOW + 365 * DAY), &[&k.root[0], &k.root[1]]);
    Feed { root, targets, snapshot, timestamp, blob }
}

/// A client that took `f` through every step.
fn updated(f: &Feed) -> Client {
    let mut c = Client::new(&f.root).unwrap();
    c.check_root(NOW).unwrap();
    assert_eq!(c.update_timestamp(&f.timestamp, Some(NOW)), Ok(Updated::Newer));
    assert_eq!(c.update_snapshot(&f.snapshot, Some(NOW)), Ok(Updated::Newer));
    assert_eq!(c.update_targets(&f.targets, Some(NOW)), Ok(Updated::Newer));
    c
}

#[test]
fn a_feed_passes() {
    let k = keys();
    let f = feed(&k, 1);
    let c = updated(&f);
    c.check_target("boot/kernel", &f.blob).unwrap();
    let t = c.targets.as_ref().unwrap();
    assert_eq!(t.release, Release { number: 1, floor: 1, key: None });
    assert_eq!(
        c.target("boot/kernel").unwrap().blob_path(),
        format!("blobs/sha256/{}", hex(&sha256::digest(&f.blob)))
    );
}

#[test]
fn a_quiet_feed_changes_nothing_and_a_newer_one_moves_on() {
    let k = keys();
    let mut c = updated(&feed(&k, 1));
    let f1 = feed(&k, 1);
    assert_eq!(c.update_timestamp(&f1.timestamp, Some(NOW)), Ok(Updated::Same));
    let f2 = feed(&k, 2);
    assert_eq!(c.update_timestamp(&f2.timestamp, Some(NOW)), Ok(Updated::Newer));
    assert_eq!(c.update_snapshot(&f2.snapshot, Some(NOW)), Ok(Updated::Newer));
    assert_eq!(c.update_targets(&f2.targets, Some(NOW)), Ok(Updated::Newer));
    c.check_target("boot/kernel", &f2.blob).unwrap();
    // The old file no longer matches.
    assert!(matches!(c.check_target("boot/kernel", &f1.blob), Err(Refusal::Hash { .. })));
}

#[test]
fn an_expired_timestamp_is_a_frozen_feed() {
    let k = keys();
    let f = feed(&k, 1);
    let mut c = Client::new(&f.root).unwrap();
    let later = NOW + 2 * DAY;
    assert_eq!(
        c.update_timestamp(&f.timestamp, Some(later)),
        Err(Refusal::Expired { role: "timestamp", expires: NOW + DAY, now: later })
    );
    assert!(c.timestamp.is_none());
    // From the client's own store, expiry is not checked.
    assert_eq!(c.update_timestamp(&f.timestamp, None), Ok(Updated::Newer));
}

#[test]
fn the_release_key_id_is_read_back() {
    let k = keys();
    let mut c = updated(&feed(&k, 1));
    let release = Release { number: 2, floor: 2, key: Some(0x0123_4567_89ab_cdef) };
    let t = sign(&targets(2, NOW + DAY, release, &[]), &[&k.targets]);
    let s = sign(&snapshot(2, NOW + DAY, &MetaFile::of(2, &t)), &[&k.snapshot]);
    let ts = sign(&timestamp(2, NOW + DAY, &MetaFile::of(2, &s)), &[&k.timestamp]);
    c.update_timestamp(&ts, Some(NOW)).unwrap();
    c.update_snapshot(&s, Some(NOW)).unwrap();
    c.update_targets(&t, Some(NOW)).unwrap();
    assert_eq!(c.targets.as_ref().unwrap().release, release);
    // One that is not 16 hex digits is refused, signed or not.
    let mut v = targets(3, NOW + DAY, release, &[]);
    if let Value::Object(m) = &mut v
        && let Some(Value::Object(custom)) = m.get_mut("custom")
    {
        custom.insert("release_key".into(), Value::Str("xyz".into()));
    }
    let t = sign(&v, &[&k.targets]);
    let s = sign(&snapshot(3, NOW + DAY, &MetaFile::of(3, &t)), &[&k.snapshot]);
    let ts = sign(&timestamp(3, NOW + DAY, &MetaFile::of(3, &s)), &[&k.timestamp]);
    c.update_timestamp(&ts, Some(NOW)).unwrap();
    c.update_snapshot(&s, Some(NOW)).unwrap();
    assert!(matches!(c.update_targets(&t, Some(NOW)), Err(Refusal::Format { .. })));
}

#[test]
fn the_architectures_are_read_back() {
    let k = keys();
    let release = Release { number: 2, floor: 2, key: None };
    // (the list as written, whether it is taken)
    for (list, ok) in [
        (vec!["aarch64", "x86_64"], true),
        (vec!["x86_64"], true),
        (vec!["x86_64", "aarch64"], false),
        (vec!["x86_64", "x86_64"], false),
        (vec!["x86/64"], false),
    ] {
        let mut c = updated(&feed(&k, 1));
        let mut v = targets_of(2, NOW + DAY, release, &[], &[]);
        if let Value::Object(m) = &mut v
            && let Some(Value::Object(custom)) = m.get_mut("custom")
        {
            let list = list.iter().map(|a| Value::Str(a.to_string())).collect();
            custom.insert("architectures".into(), Value::Array(list));
        }
        let t = sign(&v, &[&k.targets]);
        let s = sign(&snapshot(2, NOW + DAY, &MetaFile::of(2, &t)), &[&k.snapshot]);
        let ts = sign(&timestamp(2, NOW + DAY, &MetaFile::of(2, &s)), &[&k.timestamp]);
        c.update_timestamp(&ts, Some(NOW)).unwrap();
        c.update_snapshot(&s, Some(NOW)).unwrap();
        let r = c.update_targets(&t, Some(NOW));
        assert_eq!(r.is_ok(), ok, "{list:?}: {r:?}");
        if ok {
            assert_eq!(c.targets.as_ref().unwrap().architectures, list);
        }
    }
    // A release from before them lists none.
    let c = updated(&feed(&k, 1));
    assert!(c.targets.as_ref().unwrap().architectures.is_empty());
}

#[test]
fn rollbacks_are_refused() {
    let k = keys();
    let mut c = updated(&feed(&k, 3));
    let old = feed(&k, 2);
    assert_eq!(
        c.update_timestamp(&old.timestamp, Some(NOW)),
        Err(Refusal::Rollback { role: "timestamp", trusted: 3, offered: 2 })
    );
    // A newer timestamp and snapshot that list an older targets.
    let t = sign(
        &targets(2, NOW + DAY, Release { number: 2, floor: 1, key: None }, &[]),
        &[&k.targets],
    );
    let s = sign(&snapshot(4, NOW + DAY, &MetaFile::of(2, &t)), &[&k.snapshot]);
    let ts = sign(&timestamp(4, NOW + DAY, &MetaFile::of(4, &s)), &[&k.timestamp]);
    assert_eq!(c.update_timestamp(&ts, Some(NOW)), Ok(Updated::Newer));
    assert_eq!(
        c.update_snapshot(&s, Some(NOW)),
        Err(Refusal::Rollback { role: "targets", trusted: 3, offered: 2 })
    );
    assert_eq!(c.snapshot.as_ref().unwrap().version, 3);
    // A timestamp listing an older snapshot.
    let ts = sign(&timestamp(5, NOW + DAY, &MetaFile::of(2, &old.snapshot)), &[&k.timestamp]);
    assert_eq!(
        c.update_timestamp(&ts, Some(NOW)),
        Err(Refusal::Rollback { role: "snapshot", trusted: 4, offered: 2 })
    );
}

#[test]
fn tampered_files_and_metadata_are_refused() {
    let k = keys();
    let f = feed(&k, 1);
    let c = updated(&f);
    let mut blob = f.blob.clone();
    blob[10] ^= 1;
    assert!(matches!(c.check_target("boot/kernel", &blob), Err(Refusal::Hash { .. })));
    blob.push(0);
    assert_eq!(
        c.check_target("boot/kernel", &blob),
        Err(Refusal::Length { what: "boot/kernel".into(), expected: 1000, got: 1001 })
    );
    assert_eq!(
        c.check_target("boot/other", &f.blob),
        Err(Refusal::NotInTargets { path: "boot/other".into() })
    );

    // A snapshot other than the one timestamp lists (same length).
    let mut c = Client::new(&f.root).unwrap();
    c.update_timestamp(&f.timestamp, Some(NOW)).unwrap();
    let mut s = f.snapshot.clone();
    let at = s.len() - 3;
    s[at] = if s[at] == b'0' { b'1' } else { b'0' };
    assert!(matches!(c.update_snapshot(&s, Some(NOW)), Err(Refusal::Hash { .. })));

    // A signed field changed after signing (the store's copy, unhashed).
    let text =
        core::str::from_utf8(&f.timestamp).unwrap().replace("\"version\":1}", "\"version\":9}");
    let mut c = Client::new(&f.root).unwrap();
    assert_eq!(
        c.update_timestamp(text.as_bytes(), None),
        Err(Refusal::Signatures { role: "timestamp", valid: 0, threshold: 1 })
    );
}

#[test]
fn keys_not_in_root_count_for_nothing() {
    let k = keys();
    let f = feed(&k, 1);
    let mut c = Client::new(&f.root).unwrap();
    let stranger = key(9);
    let ts = sign(&timestamp(1, NOW + DAY, &MetaFile::of(1, &f.snapshot)), &[&stranger]);
    assert_eq!(
        c.update_timestamp(&ts, Some(NOW)),
        Err(Refusal::Signatures { role: "timestamp", valid: 0, threshold: 1 })
    );
    // Another role's key does not sign for this one either.
    let ts = sign(&timestamp(1, NOW + DAY, &MetaFile::of(1, &f.snapshot)), &[&k.snapshot]);
    assert!(matches!(c.update_timestamp(&ts, Some(NOW)), Err(Refusal::Signatures { .. })));
    // Two signatures by one key are one.
    let root = sign(&root_signed(&k, 1, NOW + DAY), &[&k.root[0], &k.root[0]]);
    assert_eq!(
        Client::new(&root).err(),
        Some(Refusal::Signatures { role: "root", valid: 1, threshold: 2 })
    );
}

#[test]
fn root_rotation() {
    let k = keys();
    let f = feed(&k, 1);
    let mut c = updated(&f);
    // Root 2 rotates the timestamp key and one root key.
    let mut k2 = keys();
    k2.root[2] = key(7);
    k2.timestamp = key(8);
    let r2 = root_signed(&k2, 2, NOW + 365 * DAY);
    // Signed only by the new root keys: root 1's threshold is not met
    // (key 7 is not root 1's).
    let only_new = sign(&r2, &[&k2.root[2]]);
    assert_eq!(
        c.update_root(&only_new),
        Err(Refusal::Signatures { role: "root", valid: 0, threshold: 2 })
    );
    // Signed by two of root 1's keys of which only one stays: root 2's
    // own threshold is not met.
    let only_old = sign(&r2, &[&k.root[1], &k.root[2]]);
    assert_eq!(
        c.update_root(&only_old),
        Err(Refusal::Signatures { role: "root", valid: 1, threshold: 2 })
    );
    // A version skipped.
    let r3 = sign(&root_signed(&k2, 3, NOW + DAY), &[&k.root[0], &k.root[1]]);
    assert_eq!(c.update_root(&r3), Err(Refusal::Version { role: "root", expected: 2, got: 3 }));
    let both = sign(&r2, &[&k.root[0], &k.root[1], &k2.root[2]]);
    c.update_root(&both).unwrap();
    assert_eq!(c.root.version, 2);
    // The timestamp key rotated: what the old keys signed is dropped, so
    // the new timestamp may restart at version 1.
    assert!(c.timestamp.is_none() && c.snapshot.is_none());
    let ts = sign(&timestamp(1, NOW + DAY, &MetaFile::of(1, &f.snapshot)), &[&k2.timestamp]);
    assert_eq!(c.update_timestamp(&ts, Some(NOW)), Ok(Updated::Newer));
    assert!(matches!(c.update_timestamp(&f.timestamp, Some(NOW)), Err(Refusal::Signatures { .. })));
}

#[test]
fn an_expired_root_stops_the_client() {
    let k = keys();
    let root = sign(&root_signed(&k, 1, NOW - 1), &[&k.root[0], &k.root[1]]);
    let c = Client::new(&root).unwrap();
    assert_eq!(
        c.check_root(NOW),
        Err(Refusal::Expired { role: "root", expires: NOW - 1, now: NOW })
    );
}

#[test]
fn roles_in_order() {
    let k = keys();
    let f = feed(&k, 1);
    let mut c = Client::new(&f.root).unwrap();
    assert_eq!(
        c.update_snapshot(&f.snapshot, Some(NOW)),
        Err(Refusal::Order { role: "snapshot", needs: "timestamp" })
    );
    assert_eq!(
        c.update_targets(&f.targets, Some(NOW)),
        Err(Refusal::Order { role: "targets", needs: "snapshot" })
    );
    // Metadata of one role offered as another.
    assert!(matches!(c.update_timestamp(&f.root, Some(NOW)), Err(Refusal::Signatures { .. })));
}

#[test]
fn a_key_listed_under_another_id_is_refused() {
    let k = keys();
    let mut signed = root_signed(&k, 1, NOW + DAY);
    let Value::Object(m) = &mut signed else { panic!() };
    let Some(Value::Object(keys)) = m.get_mut("keys") else { panic!() };
    let (id, v) = keys.pop_first().unwrap();
    keys.insert(format!("0{}", &id[1..]), v);
    let root = sign(&signed, &[&k.root[0], &k.root[1]]);
    assert!(matches!(Client::new(&root), Err(Refusal::Format { role: "root", .. })));
}

#[test]
fn time() {
    assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse_time("2027-01-15T08:00:00Z"), Some(NOW));
    assert_eq!(parse_time("2024-02-29T23:59:59Z"), Some(1_709_251_199));
    assert_eq!(parse_time("2025-02-29T00:00:00Z"), None);
    assert_eq!(parse_time("2025-13-01T00:00:00Z"), None);
    assert_eq!(parse_time("2025-01-01 00:00:00Z"), None);
    assert_eq!(parse_time("2025-01-01T00:00:00+01:00"), None);
    for t in [0, NOW, 1_709_251_199, 253_402_300_799] {
        assert_eq!(parse_time(&Time(t).to_string()), Some(t));
    }
}

#[test]
fn key_ids_are_the_canonical_keys_hash() {
    let k = key(1);
    let text = format!(
        r#"{{"keytype":"ed25519","keyval":{{"public":"{}"}},"scheme":"ed25519"}}"#,
        hex(k.pk.as_ref())
    );
    assert_eq!(key_id(&k.pk), hex(&sha256::digest(text.as_bytes())));
}

// ---- the update flow (update.rs) over an in-memory feed and store ----

mod flow {
    use super::*;
    use crate::update::{Error, Event, Outcome, Remote, Store, Why, update};
    use alloc::collections::BTreeMap;
    use alloc::string::String;

    /// A bucket: files by path; records what was fetched.
    #[derive(Default)]
    struct Bucket {
        files: BTreeMap<String, Vec<u8>>,
        fetched: Vec<String>,
    }

    impl Remote for Bucket {
        fn fetch(&mut self, path: &str, max: u64) -> Option<Vec<u8>> {
            self.fetched.push(path.into());
            self.files.get(path).map(|b| b[..b.len().min(max as usize + 1)].to_vec())
        }
    }

    #[derive(Default)]
    struct Disk {
        meta: BTreeMap<String, Vec<u8>>,
        blobs: BTreeMap<[u8; 32], Vec<u8>>,
        /// The machine's own copies (`Store::local`), by tree path.
        held: BTreeMap<String, Vec<u8>>,
    }

    impl Store for Disk {
        fn load(&self, role: &str) -> Option<Vec<u8>> {
            self.meta.get(role).cloned()
        }
        fn save(&mut self, role: &str, bytes: &[u8]) -> core::result::Result<(), String> {
            self.meta.insert(role.into(), bytes.to_vec());
            Ok(())
        }
        fn has_blob(&self, sha256: &[u8; 32]) -> bool {
            self.blobs.contains_key(sha256)
        }
        fn put_blob(
            &mut self,
            sha256: &[u8; 32],
            bytes: &[u8],
        ) -> core::result::Result<(), String> {
            self.blobs.insert(*sha256, bytes.to_vec());
            Ok(())
        }
        fn local(&self, path: &str, length: u64) -> Option<(Vec<u8>, String)> {
            let b = self.held.get(path).filter(|b| b.len() as u64 == length)?;
            Some((b.clone(), "the image".into()))
        }
    }

    /// The bucket a publish of `f` (version `v`, plus a second file that
    /// never changes) leaves.
    fn bucket(k: &Keys, v: u64, kernel: &[u8]) -> Bucket {
        let lib = b"a library that stays".to_vec();
        let files = [("boot/kernel", Target::of(kernel)), ("boot/lib.dll", Target::of(&lib))];
        let t = sign(
            &targets(v, NOW + 30 * DAY, Release { number: v, floor: 1, key: None }, &files),
            &[&k.targets],
        );
        let s = sign(&snapshot(v, NOW + 7 * DAY, &MetaFile::of(v, &t)), &[&k.snapshot]);
        let ts = sign(&timestamp(v, NOW + DAY, &MetaFile::of(v, &s)), &[&k.timestamp]);
        let mut b = Bucket::default();
        b.files.insert("timestamp.json".into(), ts);
        b.files.insert(format!("{v}.snapshot.json"), s);
        b.files.insert(format!("{v}.targets.json"), t);
        b.files.insert(Target::of(kernel).blob_path(), kernel.to_vec());
        b.files.insert(Target::of(&lib).blob_path(), lib);
        b
    }

    fn shipped(k: &Keys) -> Vec<u8> {
        sign(&root_signed(k, 1, NOW + 365 * DAY), &[&k.root[0], &k.root[1]])
    }

    fn run(
        b: &mut Bucket,
        d: &mut Disk,
        root: &[u8],
        now: i64,
    ) -> (core::result::Result<Outcome, Error>, Vec<Event>) {
        let mut events = Vec::new();
        let r = update(b, d, root, now, None, &mut |e| events.push(e.clone()));
        (r, events)
    }

    /// A bucket of release `v` carrying the trees `trees` (machine, kernel
    /// bytes; each tree a kernel and a library they share), laid out per
    /// architecture (`arch::listing`).
    fn arch_bucket(k: &Keys, v: u64, trees: &[(&str, &[u8])]) -> Bucket {
        let lib = b"a library both machines have".to_vec();
        let mut listed = Vec::new();
        let mut b = Bucket::default();
        for (arch, kernel) in trees {
            listed.push((
                *arch,
                alloc::vec![
                    ("boot/kernel".to_string(), Target::of(kernel)),
                    ("boot/lib.dll".to_string(), Target::of(&lib)),
                ],
            ));
            b.files.insert(Target::of(kernel).blob_path(), kernel.to_vec());
        }
        b.files.insert(Target::of(&lib).blob_path(), lib);
        let (arches, files) = crate::arch::listing(&listed);
        let arches: Vec<&str> = arches.iter().map(String::as_str).collect();
        let files: Vec<(&str, Target)> =
            files.iter().map(|(p, t)| (p.as_str(), t.clone())).collect();
        let release = Release { number: v, floor: 1, key: None };
        let t = sign(&targets_of(v, NOW + 30 * DAY, release, &arches, &files), &[&k.targets]);
        let s = sign(&snapshot(v, NOW + 7 * DAY, &MetaFile::of(v, &t)), &[&k.snapshot]);
        let ts = sign(&timestamp(v, NOW + DAY, &MetaFile::of(v, &s)), &[&k.timestamp]);
        b.files.insert("timestamp.json".into(), ts);
        b.files.insert(format!("{v}.snapshot.json"), s);
        b.files.insert(format!("{v}.targets.json"), t);
        b
    }

    #[test]
    fn each_machine_fetches_its_own_files() {
        let k = keys();
        let root = shipped(&k);
        let trees: [(&str, &[u8]); 2] = [("x86_64", b"x64 kernel"), ("aarch64", b"arm kernel")];
        for (arch, kernel, other) in [
            ("aarch64", &b"arm kernel"[..], &b"x64 kernel"[..]),
            ("x86_64", b"x64 kernel", b"arm kernel"),
        ] {
            let mut d = Disk::default();
            let mut b = arch_bucket(&k, 1, &trees);
            let mut events = Vec::new();
            let o = update(&mut b, &mut d, &root, NOW, Some(arch), &mut |e| events.push(e.clone()))
                .unwrap();
            assert_eq!((o.files, o.fetched), (2, 2), "{arch}");
            assert_eq!(o.machine, Some((arch.to_string(), format!("{arch}/"))));
            assert_eq!(o.architectures, ["aarch64", "x86_64"]);
            assert_eq!(o.targets["boot/kernel"], Target::of(kernel));
            assert!(!b.fetched.contains(&Target::of(other).blob_path()), "{arch}: {:?}", b.fetched);
            assert!(events.contains(&Event::Fetched {
                path: format!("{arch}/boot/kernel"),
                bytes: kernel.len() as u64,
                why: Why::NotHeld,
            }));
            assert!(events.iter().any(|e| matches!(e, Event::Machine { files: 2, of: 6, .. })));
        }
        // An updater from before (every file, the kernel at its own
        // path): x86-64's.
        let mut d = Disk::default();
        let o =
            update(&mut arch_bucket(&k, 1, &trees), &mut d, &root, NOW, None, &mut |_| {}).unwrap();
        assert_eq!(o.targets["boot/kernel"], Target::of(b"x64 kernel"));
        assert_eq!(o.machine, None);
    }

    #[test]
    fn a_release_without_this_machine_is_refused_with_nothing_fetched() {
        let k = keys();
        let root = shipped(&k);
        let mut d = Disk::default();
        let mut b = arch_bucket(&k, 1, &[("x86_64", b"x64 kernel")]);
        let r = update(&mut b, &mut d, &root, NOW, Some("aarch64"), &mut |_| {});
        let Err(Error::NotFor(e)) = r else { panic!("{r:?}") };
        assert_eq!(e.to_string(), "release 1 has no files for aarch64: it carries x86_64's");
        // Its metadata checked out and is kept; no file was fetched.
        assert!(d.meta.contains_key("targets"));
        assert!(d.blobs.is_empty());
        assert!(!b.fetched.iter().any(|p| p.starts_with("blobs/")), "{:?}", b.fetched);
        // A release from before per-architecture releases: x86-64's.
        let mut d = Disk::default();
        let r = update(
            &mut bucket(&k, 1, b"kernel 1"),
            &mut d,
            &root,
            NOW,
            Some("aarch64"),
            &mut |_| {},
        );
        assert!(matches!(r, Err(Error::NotFor(ref e)) if e.legacy), "{r:?}");
        let o = update(
            &mut bucket(&k, 1, b"kernel 1"),
            &mut d,
            &root,
            NOW,
            Some("x86_64"),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(o.machine, Some(("x86_64".into(), String::new())));
        assert_eq!(o.targets["boot/kernel"], Target::of(b"kernel 1"));
    }

    #[test]
    fn first_update_takes_everything_then_a_quiet_feed_nothing() {
        let k = keys();
        let (root, mut d) = (shipped(&k), Disk::default());
        let mut b = bucket(&k, 1, b"kernel 1");
        let (r, events) = run(&mut b, &mut d, &root, NOW);
        let o = r.unwrap();
        assert_eq!(
            (o.release, o.newer, o.fetched, o.files, o.versions),
            (Release { number: 1, floor: 1, key: None }, true, 2, 2, [1, 1, 1, 1])
        );
        assert_eq!(d.blobs.len(), 2);
        assert!(d.meta.contains_key("timestamp") && d.meta.contains_key("targets"));
        assert!(events.contains(&Event::Fetched {
            path: "boot/kernel".into(),
            bytes: 8,
            why: Why::NotHeld
        }));
        // Again: only the timestamp is fetched; nothing changes.
        b.fetched.clear();
        let (r, _) = run(&mut b, &mut d, &root, NOW);
        assert_eq!(r.map(|o| (o.newer, o.fetched)), Ok((false, 0)));
        assert_eq!(b.fetched, ["2.root.json", "timestamp.json"]);
    }

    #[test]
    fn a_new_release_fetches_only_what_changed() {
        let k = keys();
        let (root, mut d) = (shipped(&k), Disk::default());
        run(&mut bucket(&k, 1, b"kernel 1"), &mut d, &root, NOW).0.unwrap();
        let mut b = bucket(&k, 2, b"kernel 2");
        let (r, _) = run(&mut b, &mut d, &root, NOW);
        let o = r.unwrap();
        assert_eq!(
            (o.release, o.newer, o.fetched, o.versions),
            (Release { number: 2, floor: 1, key: None }, true, 1, [1, 2, 2, 2])
        );
        assert!(b.fetched.contains(&Target::of(b"kernel 2").blob_path()));
        assert!(
            !b.fetched
                .iter()
                .any(|p| p.contains(&hex(&Target::of(b"a library that stays").sha256)))
        );
    }

    #[test]
    fn the_machines_own_copies_are_taken_not_fetched() {
        let k = keys();
        let root = shipped(&k);
        // The image holds release 1's files: nothing of the release is
        // fetched.
        let mut d = Disk::default();
        d.held.insert("boot/kernel".into(), b"kernel 1".to_vec());
        d.held.insert("boot/lib.dll".into(), b"a library that stays".to_vec());
        let mut b = bucket(&k, 1, b"kernel 1");
        let (r, events) = run(&mut b, &mut d, &root, NOW);
        let o = r.unwrap();
        assert_eq!((o.fetched, o.fetched_bytes, o.local, o.files), (0, 0, 2, 2));
        assert_eq!(o.local_bytes, 8 + 20);
        assert!(!b.fetched.iter().any(|p| p.starts_with("blobs/")), "{:?}", b.fetched);
        assert!(events.contains(&Event::Local {
            path: "boot/kernel".into(),
            bytes: 8,
            from: "the image".into()
        }));
        assert_eq!(d.blobs[&Target::of(b"kernel 1").sha256], b"kernel 1");
        // Release 2: its new kernel is fetched, the library that stays
        // taken from the copy already in the store; a copy of another
        // release's kernel (the same length) is not the target.
        let mut b = bucket(&k, 2, b"kernel 2");
        let (r, events) = run(&mut b, &mut d, &root, NOW);
        let o = r.unwrap();
        assert_eq!((o.fetched, o.fetched_bytes, o.local), (1, 8, 0));
        assert!(events.contains(&Event::Fetched {
            path: "boot/kernel".into(),
            bytes: 8,
            why: Why::CopyDiffers("the image".into())
        }));
        // A copy that differs and a feed that tampers: refused all the
        // same (the copy is no way round the checks).
        let mut d = Disk::default();
        d.held.insert("boot/kernel".into(), b"kernel X".to_vec());
        let mut b = bucket(&k, 1, b"kernel 1");
        b.files.insert(Target::of(b"kernel 1").blob_path(), b"kernel Y".to_vec());
        let (r, _) = run(&mut b, &mut d, &root, NOW);
        assert!(matches!(r, Err(Error::Refused { refusal: Refusal::Hash { .. }, .. })), "{r:?}");
        assert!(!d.blobs.contains_key(&Target::of(b"kernel 1").sha256));
        assert!(!d.blobs.contains_key(&Target::of(b"kernel X").sha256));
    }

    #[test]
    fn refusals_keep_nothing() {
        let k = keys();
        let root = shipped(&k);
        // A tampered blob: no blob kept.
        let mut d = Disk::default();
        let mut b = bucket(&k, 1, b"kernel 1");
        b.files.insert(Target::of(b"kernel 1").blob_path(), b"kernel X".to_vec());
        let (r, _) = run(&mut b, &mut d, &root, NOW);
        assert!(matches!(r, Err(Error::Refused { refusal: Refusal::Hash { .. }, .. })), "{r:?}");
        assert!(!d.blobs.contains_key(&Target::of(b"kernel 1").sha256));
        // A frozen feed: its timestamp expired; nothing saved.
        let mut d = Disk::default();
        let (r, _) = run(&mut bucket(&k, 1, b"kernel 1"), &mut d, &root, NOW + 2 * DAY);
        assert!(
            matches!(
                r,
                Err(Error::Refused { refusal: Refusal::Expired { role: "timestamp", .. }, .. })
            ),
            "{r:?}"
        );
        assert!(d.meta.is_empty() && d.blobs.is_empty());
        // A rollback: after release 2, a feed showing release 1 again.
        let mut d = Disk::default();
        run(&mut bucket(&k, 2, b"kernel 2"), &mut d, &root, NOW).0.unwrap();
        let (r, _) = run(&mut bucket(&k, 1, b"kernel 1"), &mut d, &root, NOW);
        assert!(
            matches!(
                r,
                Err(Error::Refused { refusal: Refusal::Rollback { role: "timestamp", .. }, .. })
            ),
            "{r:?}"
        );
        // A file the signed targets name but the feed lacks.
        let mut d = Disk::default();
        let mut b = bucket(&k, 1, b"kernel 1");
        b.files.remove(&Target::of(b"kernel 1").blob_path());
        let (r, _) = run(&mut b, &mut d, &root, NOW);
        assert_eq!(r, Err(Error::Missing { file: Target::of(b"kernel 1").blob_path() }));
    }

    #[test]
    fn a_new_root_is_taken_and_kept() {
        let k = keys();
        let (root, mut d) = (shipped(&k), Disk::default());
        let mut b = bucket(&k, 1, b"kernel 1");
        let r2 = sign(&root_signed(&k, 2, NOW + 365 * DAY), &[&k.root[0], &k.root[1]]);
        b.files.insert("2.root.json".into(), r2.clone());
        let (r, events) = run(&mut b, &mut d, &root, NOW);
        assert!(r.is_ok(), "{r:?}");
        assert!(events.contains(&Event::Root { version: 2 }));
        assert_eq!(d.meta.get("root"), Some(&r2));
        // A root signed by too few of root 2's keys is refused.
        let mut b = bucket(&k, 1, b"kernel 1");
        b.files.insert("3.root.json".into(), sign(&root_signed(&k, 3, NOW + DAY), &[&k.root[0]]));
        let (r, _) = run(&mut b, &mut d, &root, NOW);
        assert!(
            matches!(
                r,
                Err(Error::Refused { refusal: Refusal::Signatures { role: "root", .. }, .. })
            ),
            "{r:?}"
        );
    }
}
