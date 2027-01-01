//! The file system: drive C:, as small as a program needs it.
//!
//! One table holds the names of the files and directories, another the open
//! files; what a file holds is a store of `mem`'s. Files the board brings
//! stay in flash; the pages a program writes take frames of its own pool and
//! are gone with it, unless the board asks for them (`Kernel::written`). Names are ASCII, 39 characters at most: a
//! longer one is a gap when a file is to have it, and else one that does not
//! exist.

use super::names::{self, FILE_RIGHTS, Text, granted, upper};
use super::*;
use crate::mem::Use;

/// The volume's serial number: "gala".
const SERIAL: u32 = 0x6761_6c61;
const NODES: usize = 28;
const OPENS: usize = 12;
/// Directories being listed at the same time.
const SCANS: usize = 3;
const NAME: usize = 39;

const ROOT: u8 = 0;
/// The stores of the program's own file and its ntdll's: `mount` makes them
/// first.
pub(super) const PROGRAM: u8 = 0;
pub(super) const NTDLL: u8 = 1;
const NONE: u8 = u8::MAX;
pub(super) const VOLUME: &[u8] = b"\\Device\\HarddiskVolume1";

pub(super) const READ_DATA: u32 = 1;
pub(super) const WRITE_DATA: u32 = 2;
const APPEND_DATA: u32 = 4;
pub(super) const EXECUTE: u32 = 0x20;
const READ_ATTRIBUTES: u32 = 0x80;
const WRITE_ATTRIBUTES: u32 = 0x100;
const DELETE: u32 = 0x1_0000;

const READONLY: u8 = 0x01;
const DIRECTORY: u8 = 0x10;
const ARCHIVE: u8 = 0x20;
/// The attributes a program may set: read-only, hidden, system, archive.
const SETTABLE: u8 = 0x27;

const DIRECTORY_FILE: u32 = 0x1;
const SYNCHRONOUS: u32 = 0x30;
const NON_DIRECTORY_FILE: u32 = 0x40;
const DELETE_ON_CLOSE: u32 = 0x1000;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Name {
    len: u8,
    text: [u8; NAME],
}

impl Name {
    const EMPTY: Name = Name { len: 0, text: [0; NAME] };

    /// None: not a name a file here can have.
    fn new(units: &[u16]) -> Option<Name> {
        let mut n = Name { len: units.len() as u8, ..Self::EMPTY };
        for (to, &c) in n.text.get_mut(..units.len())?.iter_mut().zip(units) {
            *to = u8::try_from(c).ok().filter(u8::is_ascii)?;
        }
        Some(n)
    }

    fn text(&self) -> &[u8] {
        &self.text[..usize::from(self.len)]
    }

    /// As a directory sorts its names.
    fn order(&self, o: &Name) -> core::cmp::Ordering {
        let folded = |n: &Name| n.text.map(|c| c.to_ascii_uppercase());
        folded(self).cmp(&folded(o)) // the text past the end is zeros
    }
}

#[derive(Clone, Copy)]
struct Node {
    name: Name,
    /// NONE: the row is free. The root's is itself.
    parent: u8,
    /// Its contents (NONE: a directory).
    store: u8,
    attributes: u8,
    /// It goes when its last open file does.
    deleted: bool,
    /// Not as the board brought it.
    changed: bool,
    created: u64,
    written: u64,
}

impl Node {
    const FREE: Node = Node {
        name: Name::EMPTY,
        parent: NONE,
        store: NONE,
        attributes: 0,
        deleted: false,
        changed: false,
        created: 0,
        written: 0,
    };
}

/// Read, write and delete, as bits: in an open file's access and share.
const READ: u8 = 1;
const WRITE: u8 = 2;
const REMOVE: u8 = 4;

#[derive(Clone, Copy)]
struct Open {
    /// NONE: the row is free.
    node: u8,
    access: u8,
    share: u8,
    /// FILE_SYNCHRONOUS_IO_*: the handle has a position.
    mode: u8,
    delete_on_close: bool,
    signaled: bool,
    position: u64,
}

/// How far a directory's listing is.
#[derive(Clone, Copy)]
struct Scan {
    /// NONE: the row is free.
    open: u8,
    /// 0: before ".", 1: before "..", 2: after `last`.
    stage: u8,
    last: Name,
    mask: Name,
}

pub(super) struct Files {
    nodes: [Node; NODES],
    opens: [Open; OPENS],
    scans: [Scan; SCANS],
}

/// NtCreateFile's arguments on what to do.
pub(super) struct How {
    pub attributes: u32,
    pub share: u32,
    pub disposition: u32,
    pub options: u32,
}

impl How {
    pub const OPEN: How = How { attributes: 0, share: 0, disposition: 1, options: 0 };
}

/// What a path leads to.
enum Place {
    Node(u8),
    /// Nothing; its directory is there. (None: a name no file here can
    /// have.)
    Missing(u8, Option<Name>),
}

struct Target {
    place: Place,
    /// The path ends in `\`.
    directory: bool,
}

fn is_name(units: &[u16]) -> bool {
    let bad = |&c: &u16| c < 0x20 || b"\"*/:<>?|".iter().any(|&b| c == b.into());
    !units.is_empty() && !units.iter().any(bad)
}

/// Whether a file's name matches a mask: `*` and `?`, and what kernel32
/// makes of them for MS-DOS's rules (FsRtlIsNameInExpression): `<` any run
/// up to the last period, `>` a character or none at a period or the end,
/// `"` a period or none at the end.
fn matches(mask: &[u8], name: &[u8]) -> bool {
    // The mask's positions that can be next, a bit each: no backtracking.
    let skip = |mut set: u64, next: Option<u8>| {
        for (m, &c) in mask.iter().enumerate() {
            let empty = match c {
                b'*' | b'<' => true,
                b'>' => matches!(next, None | Some(b'.')),
                b'"' => next.is_none(),
                _ => false,
            };
            if empty && set >> m & 1 != 0 {
                set |= 2 << m;
            }
        }
        set
    };
    let last_dot = name.iter().rposition(|&c| c == b'.');
    let mut set = skip(1, name.first().copied());
    for (n, &unit) in name.iter().enumerate() {
        let mut next = 0;
        for (m, &c) in mask.iter().enumerate().filter(|(m, _)| set >> m & 1 != 0) {
            next |= match c {
                b'*' => 1 << m,
                b'<' if last_dot != Some(n) => 1 << m,
                b'?' => 2 << m,
                b'>' if unit != b'.' => 2 << m,
                b'"' if unit == b'.' => 2 << m,
                b'<' | b'>' | b'"' => 0,
                c if c.eq_ignore_ascii_case(&unit) => 2 << m,
                _ => 0,
            };
        }
        set = skip(next, name.get(n + 1).copied());
    }
    set >> mask.len() & 1 != 0
}
const _: () = assert!(NAME < 63);

/// The rest of a path below drive C:, from its `\` on.
fn on_volume(path: &[u16]) -> Call<Option<&[u16]>> {
    let strip = |prefix: &str| {
        let (head, rest) = path.split_at_checked(prefix.len())?;
        names::is(head, prefix).then_some(rest)
    };
    let volume = core::str::from_utf8(VOLUME).unwrap_or("");
    let rest = if let Some(rest) = strip(volume) {
        rest
    } else if let Some(rest) = strip("\\??\\").or_else(|| strip("\\DosDevices\\")) {
        match rest {
            [drive, colon, rest @ ..] if *colon == u16::from(b':') => {
                if upper(*drive) != u16::from(b'C') {
                    return Err(STATUS_OBJECT_PATH_NOT_FOUND);
                }
                rest
            }
            _ => return Ok(None),
        }
    } else if path.first() == Some(&u16::from(b'\\')) {
        return Ok(None);
    } else {
        return Err(STATUS_OBJECT_PATH_SYNTAX_BAD);
    };
    // `\Device\HarddiskVolume12` is not this one; `C:` alone is the volume.
    Ok(Some(rest).filter(|r| r.first() == Some(&u16::from(b'\\'))))
}

impl Files {
    pub const EMPTY: Files = Files {
        nodes: [Node::FREE; NODES],
        opens: [Open {
            node: NONE,
            access: 0,
            share: 0,
            mode: 0,
            delete_on_close: false,
            signaled: false,
            position: 0,
        }; OPENS],
        scans: [Scan { open: NONE, stage: 0, last: Name::EMPTY, mask: Name::EMPTY }; SCANS],
    };

    /// Whether every open file is one object's and on a file, and every file
    /// in a directory.
    pub fn consistent(&self, objects: impl Fn(u8) -> usize) -> Result<(), &'static str> {
        for (n, o) in (0..).zip(&self.opens) {
            if objects(n) != usize::from(o.node != NONE) {
                return Err("an open file without its object");
            }
            if o.node != NONE && self.node(n).parent == NONE {
                return Err("an open file on a file that is gone");
            }
        }
        for n in self.nodes.iter().filter(|n| n.parent != NONE) {
            let parent = &self.nodes[usize::from(n.parent)];
            if parent.parent == NONE || parent.store != NONE {
                return Err("a file in no directory");
            }
        }
        Ok(())
    }

    fn node(&self, open: u8) -> &Node {
        &self.nodes[usize::from(self.opens[usize::from(open)].node)]
    }

    fn node_mut(&mut self, open: u8) -> &mut Node {
        &mut self.nodes[usize::from(self.opens[usize::from(open)].node)]
    }

    /// An open file's contents; None: a directory.
    pub fn store_of(&self, open: u8) -> Option<u8> {
        Some(self.node(open).store).filter(|&s| s != NONE)
    }

    pub fn is_signaled(&self, open: u8) -> bool {
        self.opens[usize::from(open)].signaled
    }

    fn children(&self, dir: u8) -> impl Iterator<Item = (u8, &Node)> {
        let nodes = (0..).zip(&self.nodes);
        nodes.filter(move |&(i, n)| i != ROOT && n.parent == dir)
    }

    fn child(&self, dir: u8, name: &[u16]) -> Option<u8> {
        let same = |n: &Name| {
            n.text().len() == name.len()
                && n.text().iter().zip(name).all(|(&a, &b)| upper(a.into()) == upper(b))
        };
        self.children(dir).find(|(_, n)| same(&n.name)).map(|(i, _)| i)
    }

    fn opens_of(&self, node: u8) -> impl Iterator<Item = &Open> {
        self.opens.iter().filter(move |o| o.node == node)
    }

    /// Walks `path` from directory `at`.
    fn walk(&self, mut at: u8, path: &[u16]) -> Call<Target> {
        let slash = u16::from(b'\\');
        let (path, directory) = match path {
            [rest @ .., last] if *last == slash => (rest, true),
            _ => (path, false),
        };
        if path.is_empty() {
            return Ok(Target { place: Place::Node(at), directory });
        }
        let mut parts = path.split(|&c| c == slash).peekable();
        while let Some(part) = parts.next() {
            if !is_name(part) {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            if self.nodes[usize::from(at)].store != NONE {
                return Err(STATUS_OBJECT_PATH_NOT_FOUND);
            }
            at = match self.child(at, part) {
                Some(node) => node,
                None if parts.peek().is_none() => {
                    return Ok(Target { place: Place::Missing(at, Name::new(part)), directory });
                }
                None => return Err(STATUS_OBJECT_PATH_NOT_FOUND),
            };
        }
        Ok(Target { place: Place::Node(at), directory })
    }

    /// A new row; its contents are the caller's to add.
    fn add(&mut self, parent: u8, name: Name, attributes: u8, now: u64) -> Call<u8> {
        let i = self.nodes.iter().position(|n| n.parent == NONE).ok_or(STATUS_DISK_FULL)?;
        self.nodes[i] = Node { name, parent, attributes, created: now, written: now, ..Node::FREE };
        Ok(i as u8)
    }

    /// The path of an open file, with or without the volume.
    pub fn path_of(&self, open: u8, volume: bool, text: &mut Text) -> Call<()> {
        self.path(self.opens[usize::from(open)].node, volume, text)
    }

    /// The path of the file that has these contents, if one still does.
    pub fn path_of_store(&self, store: u8, text: &mut Text) -> Option<Call<()>> {
        let node = self.nodes.iter().position(|n| n.parent != NONE && n.store == store)?;
        Some(self.path(node as u8, true, text))
    }

    fn path(&self, node: u8, volume: bool, text: &mut Text) -> Call<()> {
        if volume {
            text.push_ascii(VOLUME)?;
        }
        if node == ROOT {
            return text.push_ascii(b"\\");
        }
        // From the root down: no path is deeper than there are nodes.
        let mut chain = [ROOT; NODES];
        let mut depth = 0;
        let mut at = node;
        while at != ROOT && depth < NODES {
            chain[depth] = at;
            depth += 1;
            at = self.nodes[usize::from(at)].parent;
        }
        for &n in chain[..depth].iter().rev() {
            text.push_ascii(b"\\")?;
            text.push_ascii(self.nodes[usize::from(n)].name.text())?;
        }
        Ok(())
    }

    /// Windows' rules of sharing; opens for neither reading, writing nor
    /// deleting take no part.
    fn may_share(&self, node: u8, access: u8, share: u8) -> bool {
        access == 0
            || self
                .opens_of(node)
                .filter(|o| o.access != 0)
                .all(|o| access & !o.share == 0 && o.access & !share == 0)
    }

    /// The next name of a listing.
    fn next(&self, scan: &mut Scan) -> Option<(Name, &Node)> {
        let dir = self.opens[usize::from(scan.open)].node;
        let node = &self.nodes[usize::from(dir)];
        while scan.stage < 2 {
            scan.stage += 1;
            let (name, node) = if scan.stage == 1 {
                (Name::new(&[0x2e]), node)
            } else {
                (Name::new(&[0x2e, 0x2e]), &self.nodes[usize::from(node.parent)])
            };
            if let Some(name) = name
                && dir != ROOT
                && matches(scan.mask.text(), name.text())
            {
                return Some((name, node));
            }
        }
        let rest = self.children(dir).map(|(_, n)| n);
        let rest = rest.filter(|n| n.name.order(&scan.last).is_gt());
        let next = rest
            .filter(|n| matches(scan.mask.text(), n.name.text()))
            .min_by(|a, b| a.name.order(&b.name))?;
        scan.last = next.name;
        Some((next.name, next))
    }
}

/// The bits of `READ`, `WRITE` and `REMOVE` in an access mask.
fn sharing(access: u32) -> u8 {
    let bit = |mask: u32, bit: u8| if access & mask != 0 { bit } else { 0 };
    bit(READ_DATA | EXECUTE, READ) | bit(WRITE_DATA | APPEND_DATA, WRITE) | bit(DELETE, REMOVE)
}

impl<'a, P: Platform> Kernel<'a, P> {
    // --- The volume ------------------------------------------------------------

    /// Drive C: with the board's files and the program's.
    pub(super) fn mount(&mut self, program: &'a [u8]) -> Result<(), &'static str> {
        const FULL: &str = "its files do not fit the file system's tables";
        self.files.nodes[usize::from(ROOT)] =
            Node { parent: ROOT, attributes: DIRECTORY, ..Node::FREE };
        self.put_file("Users\\Public", None).ok_or(FULL)?;
        self.put_file(self.name, Some(program)).ok_or(FULL)?;
        if let Some(ntdll) = &self.ntdll {
            self.put_file("Windows\\System32\\ntdll.dll", Some(ntdll.file)).ok_or(FULL)?;
        }
        if let Some(dll) = &self.dll {
            let node = self.put_file("Windows\\System32\\kernel32.dll", Some(dll.file));
            self.dll_store = self.files.nodes[usize::from(node.ok_or(FULL)?)].store;
        }
        for (path, bytes) in self.disk {
            self.put_file(path, Some(bytes)).ok_or(FULL)?;
        }
        Ok(())
    }

    /// A file in flash (None: a directory) and its directories.
    fn put_file(&mut self, path: &str, bytes: Option<&'a [u8]>) -> Option<u8> {
        let mut at = ROOT;
        let mut parts = path.split('\\').peekable();
        while let Some(part) = parts.next() {
            let mut units = [0; NAME];
            let mut len = 0;
            for c in part.encode_utf16() {
                *units.get_mut(len)? = c;
                len += 1;
            }
            let units = Some(&units[..len]).filter(|u| is_name(u))?;
            let contents = bytes.filter(|_| parts.peek().is_none());
            at = match self.files.child(at, units) {
                Some(there) if contents.is_none() => there,
                Some(_) => return None,
                None => {
                    let name = Name::new(units)?;
                    let attributes = if contents.is_some() { ARCHIVE } else { DIRECTORY };
                    let node = self.files.add(at, name, attributes, 0).ok()?;
                    if let Some(bytes) = contents {
                        let size = u32::try_from(bytes.len()).ok()?;
                        let store = self.space.new_store(bytes, size, Use::File)?;
                        self.files.nodes[usize::from(node)].store = store;
                    }
                    node
                }
            };
        }
        Some(at)
    }

    /// The handle in the process parameters: C:\, open for listing. It is
    /// the last one there can be: a program's own begin at the lowest.
    pub(super) fn current_directory(&mut self) -> Call<u64> {
        const ACCESS: u32 = 0x10_0021;
        let object = self.opened(ROOT, ACCESS, READ | WRITE, 0x20)?;
        self.handles[MAX_HANDLES - 1] = Some(Handle::new(object, ACCESS));
        Ok(4 * MAX_HANDLES as u64)
    }

    /// The console's input has a handle of its own, as on Windows: a
    /// console's modes are asked for by handle. The last but one.
    pub(super) fn input_handle(&mut self, console: u8) -> u64 {
        self.objects[usize::from(console)].refs += 1;
        self.handles[MAX_HANDLES - 2] = Some(Handle::new(console, 0x12_019f));
        4 * MAX_HANDLES as u64 - 4
    }

    /// An open file on `node`: its object.
    fn opened(&mut self, node: u8, access: u32, share: u8, options: u32) -> Call<u8> {
        let i = self.files.opens.iter().position(|o| o.node == NONE);
        let i = i.ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        let object = self.new_object(Body::File(i as u8)).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        self.files.opens[i] = Open {
            node,
            access: sharing(access),
            share,
            mode: (options & SYNCHRONOUS) as u8,
            delete_on_close: options & DELETE_ON_CLOSE != 0,
            signaled: false,
            position: 0,
        };
        Ok(object)
    }

    /// The last reference to an open file went.
    pub(super) fn close_file(&mut self, open: u8) {
        let o = &mut self.files.opens[usize::from(open)];
        let (i, delete) = (o.node, o.delete_on_close);
        o.node = NONE;
        self.files.scans.iter_mut().filter(|s| s.open == open).for_each(|s| s.open = NONE);
        self.files.nodes[usize::from(i)].deleted |= delete;
        self.remove_deleted(i);
    }

    /// Removes a file whose deletion was asked for, once nobody has it open.
    fn remove_deleted(&mut self, i: u8) {
        let node = self.files.nodes[usize::from(i)];
        if !node.deleted || self.files.opens_of(i).next().is_some() {
            return;
        }
        // Something came in between: it stays, as when a delete fails.
        let in_use = if node.store == NONE {
            self.files.children(i).next().is_some()
        } else {
            self.space.is_image(node.store)
        };
        if in_use {
            self.files.nodes[usize::from(i)].deleted = false;
            return;
        }
        self.remove(i);
    }

    fn remove(&mut self, i: u8) {
        let store = self.files.nodes[usize::from(i)].store;
        if store != NONE {
            self.space.let_go(store, Use::File); // its views keep it
        }
        self.files.nodes[usize::from(i)] = Node::FREE;
    }

    // --- Opening ----------------------------------------------------------------

    /// Where the file's name in OBJECT_ATTRIBUTES leads.
    fn target(&mut self, attributes: u64) -> Call<Target> {
        if attributes == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut a = names::Attributes::NONE;
        self.attributes(attributes, &mut a)?;
        self.find(a.root, a.name.units())
    }

    fn find(&mut self, root: u64, path: &[u16]) -> Call<Target> {
        if root != 0 {
            let (open, _) = self.open_of(root, 0)?;
            if path.first() == Some(&u16::from(b'\\')) {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            return self.files.walk(self.files.opens[usize::from(open)].node, path);
        }
        match on_volume(path)? {
            Some(path) => self.files.walk(ROOT, &path[1..]),
            None => {
                self.gap("a file that is not on drive C:");
                Err(STATUS_OBJECT_NAME_NOT_FOUND)
            }
        }
    }

    /// NtCreateFile(out, access, attributes, iosb, allocation size, file
    /// attributes, share, disposition, options, ea, ea length).
    #[inline(never)]
    pub(super) fn create_file(&mut self, a: [u64; 4], rsp: u64) -> Call<()> {
        let mut n = [0; 4];
        for (i, v) in (5..).zip(&mut n) {
            *v = self.arg(rsp, i)? as u32;
        }
        if self.arg(rsp, 10)? as u32 != 0 {
            return Err(STATUS_EAS_NOT_SUPPORTED);
        }
        let [attributes, share, disposition, options] = n;
        self.open_file(a, How { attributes, share, disposition, options })
    }

    pub(super) fn open_file(&mut self, a: [u64; 4], how: How) -> Call<()> {
        const CREATE: u32 = 2;
        let [out, access, attributes, iosb] = a;
        let mut access = access as u32;
        let How { disposition, options, .. } = how;
        // FILE_SUPERSEDE, FILE_OVERWRITE and FILE_OVERWRITE_IF.
        let truncates = matches!(disposition, 0 | 4 | 5);
        let directory = options & DIRECTORY_FILE != 0;
        let deletes = options & DELETE_ON_CLOSE != 0;
        if disposition > 5
            || deletes && granted(access, FILE_RIGHTS) & DELETE == 0
            || directory && (options & NON_DIRECTORY_FILE != 0 || truncates)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let target = self.target(attributes)?;
        let directory = directory || target.directory;
        let share = how.share as u8 & 7;
        let (node, access) = match target.place {
            Place::Node(i) => {
                let node = self.files.nodes[usize::from(i)];
                let is_directory = node.store == NONE;
                if is_directory && options & NON_DIRECTORY_FILE != 0 {
                    return Err(STATUS_FILE_IS_A_DIRECTORY);
                }
                if disposition == CREATE {
                    return Err(STATUS_OBJECT_NAME_COLLISION);
                }
                if !is_directory && directory {
                    return Err(STATUS_NOT_A_DIRECTORY);
                }
                let readonly = !is_directory && node.attributes & READONLY != 0;
                if readonly && access & 0x0200_0000 != 0 {
                    // The most that is allowed (MAXIMUM_ALLOWED) is less.
                    let all = FILE_RIGHTS[3] & !(WRITE_DATA | APPEND_DATA);
                    access = access & !0x0200_0000 | all;
                }
                let access = granted(access, FILE_RIGHTS);
                if readonly && (truncates || access & (WRITE_DATA | APPEND_DATA) != 0) {
                    return Err(STATUS_ACCESS_DENIED);
                }
                if readonly && deletes || i == ROOT && deletes {
                    return Err(STATUS_CANNOT_DELETE);
                }
                if is_directory && truncates {
                    return Err(STATUS_OBJECT_NAME_COLLISION);
                }
                if node.deleted {
                    return Err(STATUS_DELETE_PENDING);
                }
                // To empty a file is to write to it, whatever the handle may.
                let shares = sharing(access) | if truncates { WRITE } else { 0 };
                let running = !is_directory && self.space.is_image(node.store);
                if !self.files.may_share(i, shares, share) || running && shares & WRITE != 0 {
                    return Err(STATUS_SHARING_VIOLATION);
                }
                (i, access)
            }
            Place::Missing(..) if matches!(disposition, 1 | 4) => {
                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
            }
            Place::Missing(dir, name) => {
                if self.files.nodes[usize::from(dir)].deleted {
                    return Err(STATUS_DELETE_PENDING);
                }
                let Some(name) = name else {
                    self.gap("a file whose name is longer than 39 characters or not ASCII");
                    return Err(STATUS_OBJECT_NAME_INVALID);
                };
                let attributes =
                    if directory { DIRECTORY } else { how.attributes as u8 & SETTABLE | ARCHIVE };
                let node = self.files.add(dir, name, attributes, self.space.now)?;
                if !directory {
                    let Some(store) = self.space.new_store(&[], 0, Use::File) else {
                        self.remove(node);
                        return Err(STATUS_DISK_FULL);
                    };
                    let new = &mut self.files.nodes[usize::from(node)];
                    (new.store, new.changed) = (store, true);
                }
                (node, granted(access, FILE_RIGHTS))
            }
        };
        let created = matches!(target.place, Place::Missing(..));
        let object = match self.opened(node, access, share, options) {
            Ok(object) => object,
            Err(e) => {
                if created {
                    self.remove(node);
                }
                return Err(e);
            }
        };
        // IO_STATUS_BLOCK's Information: FILE_SUPERSEDED, _OPENED, _CREATED
        // or _OVERWRITTEN.
        let information: u64 = match (created, disposition) {
            (true, _) => 2,
            (_, 0) => 0,
            (_, 4 | 5) => 3,
            _ => 1,
        };
        if !created && truncates {
            let Body::File(open) = self.objects[usize::from(object)].body else {
                return Err(STATUS_INVALID_HANDLE);
            };
            if let Err(e) = self.resize(open, 0) {
                self.release(object);
                return Err(e);
            }
            let node = self.files.node_mut(open);
            node.attributes = how.attributes as u8 & SETTABLE | ARCHIVE;
        }
        self.done(iosb, STATUS_SUCCESS, information).inspect_err(|_| self.release(object))?;
        self.give(out, object, access)
    }

    /// Fills an IO_STATUS_BLOCK.
    fn done(&mut self, iosb: u64, status: u32, information: u64) -> Call<()> {
        self.put(iosb, &u64::from(status).to_le_bytes())?;
        self.put(iosb.wrapping_add(8), &information.to_le_bytes())
    }

    /// Sets a file's size.
    pub(super) fn resize(&mut self, open: u8, size: u64) -> Call<()> {
        let store = self.files.store_of(open).ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
        let size = u32::try_from(size).map_err(|_| STATUS_DISK_FULL)?;
        if self.space.is_image(store) {
            return Err(STATUS_USER_MAPPED_FILE);
        }
        self.space.set_store_size(store, size)?;
        self.touch(open);
        Ok(())
    }

    fn touch(&mut self, open: u8) {
        let node = self.files.node_mut(open);
        (node.written, node.changed) = (self.space.now, true);
    }

    /// The files the program made or changed, once it has ended, for a store
    /// that outlives it: `each` gets the path below C:\\, the size and what
    /// reads the contents from an offset on. (A file changed through a view
    /// alone is not among them.) Not inlined, for its paths' room.
    #[inline(never)]
    pub fn written(&self, mut each: impl FnMut(&str, u32, &dyn Fn(u32, &mut [u8]))) {
        for (i, n) in (0..).zip(&self.files.nodes) {
            if n.parent == NONE || n.store == NONE || !n.changed {
                continue;
            }
            let mut text = Text::EMPTY;
            let mut path = [0u8; 200];
            if self.files.path(i, false, &mut text).is_err() {
                continue;
            }
            for (to, &c) in path.iter_mut().zip(text.units()) {
                *to = c as u8; // names are ASCII
            }
            let path = path.get(1..text.units().len()).unwrap_or(&[]);
            let read = |at: u32, out: &mut [u8]| self.space.store_read(n.store, at, out);
            each(core::str::from_utf8(path).unwrap_or(""), self.space.store_size(n.store), &read);
        }
    }

    // --- Reading and writing ----------------------------------------------------

    /// NtReadFile and NtWriteFile(file, event, apc, context, iosb, buffer,
    /// length, offset, key).
    pub(super) fn transfer(
        &mut self,
        i: usize,
        write: bool,
        a: [u64; 4],
        rsp: u64,
    ) -> Call<Answer> {
        let [file, event, apc, _] = a;
        let mut n = [0; 4];
        for (i, v) in (4..).zip(&mut n) {
            *v = self.arg(rsp, i)?;
        }
        let [iosb, buffer, length, offset_at] = n;
        let length = length as u32;
        let h = self.handle(file)?;
        let need = if write { WRITE_DATA | APPEND_DATA } else { READ_DATA };
        if h.access() & need == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        let open = match self.objects[usize::from(h.object())].body {
            Body::File(open) => open,
            Body::Console if write => {
                return self.write_console(iosb, buffer, length.into()).map(|()| Answer::Status(0));
            }
            Body::Console => return self.read_console(i, h.object(), iosb, buffer, length),
            _ => return Err(STATUS_OBJECT_TYPE_MISMATCH),
        };
        let store = self.files.store_of(open).ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
        if apc != 0 {
            self.gap("a file's APC");
            return Err(STATUS_NOT_SUPPORTED);
        }
        let Open { mode, position, .. } = self.files.opens[usize::from(open)];
        let given = if offset_at == 0 { -2 } else { self.get_u64(offset_at)? as i64 };
        let size = u64::from(self.space.store_size(store));
        let offset = match given {
            _ if write && h.access() & need == APPEND_DATA => size,
            -1 if write => size,         // FILE_WRITE_TO_END_OF_FILE
            -2 if mode != 0 => position, // FILE_USE_FILE_POINTER_POSITION
            0.. => given as u64,
            _ => return Err(STATUS_INVALID_PARAMETER),
        };
        if event != 0 {
            self.set_event(event, 0, false)?;
        }
        self.files.opens[usize::from(open)].signaled = false;
        let (status, moved) = if write {
            self.write_store(store, offset, buffer, length)?;
            self.touch(open);
            (STATUS_SUCCESS, length)
        } else if length != 0 && offset >= size {
            (STATUS_END_OF_FILE, 0)
        } else {
            (STATUS_SUCCESS, self.read_store(store, offset, buffer, length)?)
        };
        self.done(iosb, status, moved.into())?;
        if mode != 0 && status == STATUS_SUCCESS {
            self.files.opens[usize::from(open)].position = offset + u64::from(moved);
        }
        self.files.opens[usize::from(open)].signaled = true;
        self.signaled(h.object());
        if event != 0 {
            self.set_event(event, 0, true)?;
        }
        Ok(Answer::Status(status))
    }

    fn read_store(&mut self, store: u8, offset: u64, buffer: u64, length: u32) -> Call<u32> {
        let Ok(offset) = u32::try_from(offset) else { return Ok(0) };
        let length = length.min(self.space.store_size(store).saturating_sub(offset));
        let mut chunk = [0u8; 128];
        let mut done = 0;
        while done < length {
            let n = (length - done).min(chunk.len() as u32);
            let chunk = &mut chunk[..n as usize];
            self.space.store_read(store, offset + done, chunk);
            self.put(buffer.wrapping_add(done.into()), chunk)?;
            done += n;
        }
        Ok(length)
    }

    fn write_store(&mut self, store: u8, offset: u64, buffer: u64, length: u32) -> Call<()> {
        if self.space.is_image(store) {
            return Err(STATUS_SHARING_VIOLATION);
        }
        let offset = u32::try_from(offset).map_err(|_| STATUS_DISK_FULL)?;
        self.space.store_room(store, offset, length)?; // which bounds the length
        // All of the buffer is there, or nothing is written.
        for at in (0..length).step_by(PAGE).chain(length.checked_sub(1)) {
            self.get::<1>(buffer.wrapping_add(at.into()))?;
        }
        let mut chunk = [0u8; 128];
        let mut done = 0;
        while done < length {
            let n = (length - done).min(chunk.len() as u32);
            let chunk = &mut chunk[..n as usize];
            self.get_into(buffer.wrapping_add(done.into()), chunk)?;
            self.space.store_write(store, offset + done, chunk)?;
            done += n;
        }
        Ok(())
    }

    /// NtFlushBuffersFile(file, iosb): nothing is held back.
    pub(super) fn flush_file(&mut self, file: u64, iosb: u64) -> Call<()> {
        let (_, access) = self.open_of(file, 0)?;
        if access & (WRITE_DATA | APPEND_DATA) == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        self.done(iosb, STATUS_SUCCESS, 0)
    }

    // --- Information -------------------------------------------------------------

    /// FILE_BASIC_INFORMATION.
    fn basic(node: &Node) -> [u8; 40] {
        let mut b = [0; 40];
        let (created, written) = (EPOCH + node.created, EPOCH + node.written);
        for (at, t) in [(0, created), (8, written), (16, written), (24, written)] {
            b[at..at + 8].copy_from_slice(&t.to_le_bytes());
        }
        b[32] = shown(node.attributes);
        b
    }

    /// Its size, and what it takes on the volume.
    fn sizes(&self, node: &Node) -> [u64; 2] {
        let size = if node.store == NONE { 0 } else { self.space.store_size(node.store) };
        [size.into(), u64::from(size).next_multiple_of(PAGE as u64)]
    }

    /// NtQueryAttributesFile(attributes, out).
    #[inline(never)]
    pub(super) fn query_attributes(&mut self, attributes: u64, out: u64) -> Call<()> {
        let target = self.target(attributes)?;
        let Place::Node(i) = target.place else { return Err(STATUS_OBJECT_NAME_NOT_FOUND) };
        let node = &self.files.nodes[usize::from(i)];
        if target.directory && node.store != NONE {
            return Err(STATUS_NOT_A_DIRECTORY);
        }
        let b = Self::basic(node);
        self.put(out, &b)
    }

    /// NtQueryInformationFile(file, iosb, out, length, class).
    #[inline(never)]
    pub(super) fn query_file(&mut self, a: [u64; 4], rsp: u64) -> Call<()> {
        let class = self.arg(rsp, 4)? as u32;
        let [file, iosb, out, room] = a;
        let room = room as u32;
        let (open, access) = self.open_of(file, 0)?;
        let Open { mode, position, node: i, .. } = self.files.opens[usize::from(open)];
        let node = *self.files.node(open);
        let mut b = [0u8; 40];
        let len = match class {
            4 => {
                if access & READ_ATTRIBUTES == 0 {
                    return Err(STATUS_ACCESS_DENIED);
                }
                b = Self::basic(&node);
                40
            }
            // FILE_STANDARD_INFORMATION
            5 => {
                let [size, allocated] = self.sizes(&node);
                b[..8].copy_from_slice(&allocated.to_le_bytes());
                b[8..16].copy_from_slice(&size.to_le_bytes());
                b[16] = u8::from(!node.deleted); // NumberOfLinks
                b[20] = u8::from(node.deleted);
                b[21] = u8::from(node.store == NONE);
                24
            }
            // FileInternalInformation: the file's number.
            6 => {
                b[0] = i + 1;
                8
            }
            9 => return self.file_name(open, iosb, out, room),
            14 => {
                b[..8].copy_from_slice(&position.to_le_bytes());
                8
            }
            16 => {
                b[0] = mode;
                4
            }
            // FileAttributeTagInformation
            35 => {
                b[0] = shown(node.attributes);
                8
            }
            // FILE_ID_INFORMATION: the volume's serial number and the file's.
            59 => {
                b[..4].copy_from_slice(&SERIAL.to_le_bytes());
                b[8] = i + 1;
                24
            }
            _ => {
                return self.no_class(0x11, class, "a file information class");
            }
        };
        if room < len {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        self.put(out, &b[..len as usize])?;
        self.done(iosb, STATUS_SUCCESS, len.into())
    }

    /// FILE_NAME_INFORMATION: as much of the name as fits.
    fn file_name(&mut self, open: u8, iosb: u64, out: u64, room: u32) -> Call<()> {
        let mut text = Text::EMPTY;
        self.files.path_of(open, false, &mut text)?;
        let units = text.units();
        let fits = (room.checked_sub(4).ok_or(STATUS_INFO_LENGTH_MISMATCH)? / 2) as usize;
        let length = 2 * units.len() as u32;
        self.put(out, &length.to_le_bytes())?;
        for (n, c) in (0..).zip(&units[..units.len().min(fits)]) {
            self.put(out.wrapping_add(4 + 2 * n), &c.to_le_bytes())?;
        }
        let whole = fits >= units.len();
        let status = if whole { STATUS_SUCCESS } else { STATUS_BUFFER_OVERFLOW };
        let information = if whole { 4 + length } else { room };
        self.done(iosb, status, information.into())?;
        if whole { Ok(()) } else { Err(status) }
    }

    /// NtSetInformationFile(file, iosb, in, length, class).
    #[inline(never)]
    pub(super) fn set_file(&mut self, a: [u64; 4], rsp: u64) -> Call<()> {
        let class = self.arg(rsp, 4)? as u32;
        let [file, iosb, at, len] = a;
        let (need, access) = match class {
            4 => (40, WRITE_ATTRIBUTES),
            10 => (24, DELETE),
            13 => (1, DELETE),
            14 => (8, 0),
            19 | 20 => (8, WRITE_DATA),
            _ => {
                return self.no_class(0x27, class, "a file information class to set");
            }
        };
        if (len as u32) < need {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        let (open, _) = self.open_of(file, access)?;
        match class {
            4 => {
                let b: [u8; 40] = self.get(at)?;
                let node = self.files.node_mut(open);
                // Zeros, and -1, leave a time as it is.
                let time = |at| u64_at(&b, at).and_then(|t| t.checked_sub(EPOCH));
                let time = |at| time(at).filter(|&t| t < 1 << 62);
                node.created = time(0).unwrap_or(node.created);
                node.written = time(16).unwrap_or(node.written);
                if b[32..36] != [0; 4] {
                    node.attributes = node.attributes & DIRECTORY | b[32] & SETTABLE;
                }
            }
            10 => self.rename(open, at, len as u32)?,
            13 => {
                let [delete] = self.get(at)?;
                self.dispose(open, delete != 0)?;
            }
            14 => {
                let position = self.get_u64(at)?;
                if position >> 63 != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                self.files.opens[usize::from(open)].position = position;
            }
            // FileAllocationInformation and FileEndOfFileInformation.
            _ => {
                let size = self.get_u64(at)?;
                if size >> 63 != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                // "The end-of-file position must always be less than or equal
                // to the allocation size": a smaller allocation cuts the file
                // short. A larger one reserves room and changes nothing that
                // a program reads; this volume has none to set aside.
                let Node { store, .. } = *self.files.node(open);
                if class == 19 && store != NONE {
                    let end = u64::from(self.space.store_size(store));
                    if size >= end {
                        return self.done(iosb, STATUS_SUCCESS, 0);
                    }
                }
                self.resize(open, size)?;
            }
        }
        self.done(iosb, STATUS_SUCCESS, 0)
    }

    /// FileDispositionInformation.
    fn dispose(&mut self, open: u8, delete: bool) -> Call<()> {
        let i = self.files.opens[usize::from(open)].node;
        let node = self.files.nodes[usize::from(i)];
        if delete {
            let running = node.store != NONE && self.space.is_image(node.store);
            if i == ROOT || node.attributes & READONLY != 0 || running {
                return Err(STATUS_CANNOT_DELETE);
            }
            if self.files.children(i).next().is_some() {
                return Err(STATUS_DIRECTORY_NOT_EMPTY);
            }
        }
        self.files.nodes[usize::from(i)].deleted = delete;
        Ok(())
    }

    /// FILE_RENAME_INFORMATION: a path, or a name in the same directory or
    /// in one that is open.
    fn rename(&mut self, open: u8, at: u64, len: u32) -> Call<()> {
        let b: [u8; 20] = self.get(at)?;
        let root = u64_at(&b, 8).unwrap_or(0);
        let length = u32_at(&b, 16).unwrap_or(0);
        if length == 0 || !length.is_multiple_of(2) || length > len - 20 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut path = Text::EMPTY;
        self.read_text(at.wrapping_add(20), length as usize, &mut path)?;
        let i = self.files.opens[usize::from(open)].node;
        let Node { parent, .. } = self.files.nodes[usize::from(i)];
        if i == ROOT {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let path = path.units();
        let target = if root == 0 && path.first() != Some(&u16::from(b'\\')) {
            if path.contains(&u16::from(b'\\')) {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            self.files.walk(parent, path)?
        } else {
            self.find(root, path)?
        };
        let there = match target.place {
            Place::Node(there) => Some(there),
            Place::Missing(..) => None,
        };
        // The new name as it is spelled.
        let last = path.iter().rposition(|&c| c == u16::from(b'\\')).map_or(0, |n| n + 1);
        let Some(name) = Name::new(&path[last..]).filter(|n| n.len != 0) else {
            self.gap("a file whose name is longer than 39 characters or not ASCII");
            return Err(STATUS_OBJECT_NAME_INVALID);
        };
        let dir = match target.place {
            Place::Missing(dir, _) => dir,
            Place::Node(n) => self.files.nodes[usize::from(n)].parent,
        };
        if self.files.nodes[usize::from(dir)].deleted {
            return Err(STATUS_DELETE_PENDING);
        }
        // Not into itself, and not away from under an open file.
        let mut up = dir;
        while up != ROOT {
            if up == i {
                return Err(STATUS_INVALID_PARAMETER);
            }
            up = self.files.nodes[usize::from(up)].parent;
        }
        if self.files.opens.iter().any(|o| o.node != NONE && self.below(o.node, i)) {
            return Err(STATUS_ACCESS_DENIED);
        }
        if let Some(there) = there.filter(|&t| t != i) {
            if b[0] == 0 {
                return Err(STATUS_OBJECT_NAME_COLLISION);
            }
            let node = &self.files.nodes[usize::from(there)];
            if node.store == NONE
                || node.attributes & READONLY != 0
                || self.space.is_image(node.store)
                || self.files.opens_of(there).next().is_some()
            {
                return Err(STATUS_ACCESS_DENIED);
            }
            self.remove(there);
        }
        let node = &mut self.files.nodes[usize::from(i)];
        (node.parent, node.name) = (dir, name);
        Ok(())
    }

    /// Whether `node` lies in directory `dir`, at whatever depth.
    fn below(&self, mut node: u8, dir: u8) -> bool {
        while node != ROOT {
            node = self.files.nodes[usize::from(node)].parent;
            if node == dir {
                return true;
            }
        }
        false
    }

    /// NtQueryDirectoryFile(file, event, apc, context, iosb, out, length,
    /// class, single, mask, restart).
    #[inline(never)]
    pub(super) fn query_directory(&mut self, a: [u64; 4], rsp: u64) -> Call<()> {
        let [file, event, apc, _] = a;
        let mut n = [0; 7];
        for (i, v) in (4..).zip(&mut n) {
            *v = self.arg(rsp, i)?;
        }
        let [iosb, out, room, class, single, mask, restart] = n;
        let (room, class) = (room as u32, class as u32);
        // Where the name is; the classes begin alike.
        let fixed = match class {
            1 => 64,   // FileDirectoryInformation
            2 => 68,   // FileFullDirectoryInformation
            3 => 94,   // FileBothDirectoryInformation
            12 => 12,  // FileNamesInformation
            37 => 104, // FileIdBothDirectoryInformation
            38 => 80,  // FileIdFullDirectoryInformation
            _ => {
                return self.no_class(0x35, class, "a directory information class");
            }
        };
        if room < fixed as u32 {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        let (open, _) = self.open_of(file, READ_DATA)?;
        if self.files.store_of(open).is_some() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if event != 0 || apc != 0 {
            self.gap("a directory listing with an event or an APC");
            return Err(STATUS_NOT_SUPPORTED);
        }
        let slot = self.files.scans.iter().position(|s| s.open == open);
        let first = slot.is_none();
        let slot = slot.or_else(|| self.files.scans.iter().position(|s| s.open == NONE));
        let Some(slot) = slot else {
            self.gap("more than 3 directories listed at a time");
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        let mut scan = self.files.scans[slot];
        if first || restart as u8 != 0 {
            if first {
                scan.mask = Name { len: 1, ..Name::EMPTY };
                scan.mask.text[0] = b'*';
            }
            if mask != 0 {
                scan.mask = self.mask(mask)?.unwrap_or(scan.mask);
            }
            scan = Scan { open, stage: 0, last: Name::EMPTY, ..scan };
        }
        let fresh = scan.stage == 0;
        let (mut at, mut end, mut previous) = (0u32, 0u32, None::<u32>);
        loop {
            let before = scan;
            let Some((name, node)) = self.files.next(&mut scan) else { break };
            let mut b = [0u8; 104 + 2 * NAME];
            self.entry(&mut b, class, node);
            let len = 2 * usize::from(name.len);
            let length_at = if class == 12 { 8 } else { 60 };
            b[length_at] = len as u8;
            for (n, &c) in name.text().iter().enumerate() {
                b[fixed + 2 * n] = c;
            }
            let total = (fixed + len) as u32;
            if total > room - at {
                scan = before;
                if at == 0 {
                    // Not even one: what fits of it.
                    self.put(out, &b[..room as usize])?;
                    self.done(iosb, STATUS_BUFFER_OVERFLOW, room.into())?;
                    return Err(STATUS_BUFFER_OVERFLOW);
                }
                break;
            }
            self.put(out.wrapping_add(at.into()), &b[..total as usize])?;
            if let Some(p) = previous {
                self.put(out.wrapping_add(p.into()), &(at - p).to_le_bytes())?;
            }
            previous = Some(at);
            end = at + total;
            at = end.next_multiple_of(8);
            if single as u8 != 0 || at >= room {
                break;
            }
        }
        self.files.scans[slot] = scan;
        let status = match (previous, fresh) {
            (Some(_), _) => STATUS_SUCCESS,
            (None, true) => STATUS_NO_SUCH_FILE,
            (None, false) => STATUS_NO_MORE_FILES,
        };
        self.done(iosb, status, end.into())?;
        if status == STATUS_SUCCESS { Ok(()) } else { Err(status) }
    }

    /// The mask of a listing at a UNICODE_STRING; None: an empty one.
    fn mask(&mut self, at: u64) -> Call<Option<Name>> {
        let b: [u8; 16] = self.get(at)?;
        let mut text = Text::EMPTY;
        let len = u16_at(&b, 0).unwrap_or(0).into();
        self.read_text(u64_at(&b, 8).unwrap_or(0), len, &mut text)?;
        let units = text.units();
        if units.is_empty() {
            return Ok(None);
        }
        let mut mask = Name { len: units.len() as u8, ..Name::EMPTY };
        let Some(to) = mask.text.get_mut(..units.len()) else {
            self.gap("a mask longer than 39 characters");
            return Err(STATUS_NAME_TOO_LONG);
        };
        for (to, &c) in to.iter_mut().zip(units) {
            // No name has a character that is not ASCII, nor a NUL.
            *to = u8::try_from(c).ok().filter(u8::is_ascii).unwrap_or(0);
        }
        Ok(Some(mask))
    }

    /// What a listing tells of `node`, but for its name.
    fn entry(&self, b: &mut [u8], class: u32, node: &Node) {
        if class == 12 {
            return;
        }
        let basic = Self::basic(node);
        b[8..40].copy_from_slice(&basic[..32]);
        let [size, allocated] = self.sizes(node);
        b[40..48].copy_from_slice(&size.to_le_bytes());
        b[48..56].copy_from_slice(&allocated.to_le_bytes());
        b[56..60].copy_from_slice(&basic[32..36]);
        let id_at = match class {
            37 => 96,
            38 => 72,
            _ => return,
        };
        let row = self.files.nodes.iter().position(|n| core::ptr::eq(n, node));
        b[id_at] = row.unwrap_or(0) as u8 + 1;
    }

    /// NtQueryVolumeInformationFile(file, iosb, out, length, class).
    #[inline(never)]
    pub(super) fn query_volume(&mut self, a: [u64; 4], rsp: u64) -> Call<()> {
        let class = self.arg(rsp, 4)? as u32;
        let [file, iosb, out, room] = a;
        let (_, body) = self.body(file, 0)?;
        let console = match body {
            Body::File(_) => false,
            Body::Console => true,
            _ => return Err(STATUS_OBJECT_TYPE_MISMATCH),
        };
        if console && class != 4 {
            return Err(STATUS_INVALID_DEVICE_REQUEST);
        }
        let mut b = [0u8; 28];
        let mut put = |at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        let (len, least) = match class {
            // FILE_FS_VOLUME_INFORMATION: no label, a serial number.
            1 => {
                put(8, SERIAL);
                (18, 24)
            }
            // FILE_FS_SIZE_INFORMATION: clusters of a page, of the pool.
            3 => {
                put(0, self.space.frames() as u32);
                put(8, self.space.free_frames() as u32);
                put(16, 8);
                put(20, 512);
                (24, 24)
            }
            // FILE_FS_DEVICE_INFORMATION: a disk, mounted; or the console.
            4 => {
                put(0, if console { 0x50 } else { 7 });
                put(4, if console { 0 } else { 0x20 });
                (8, 8)
            }
            // FILE_FS_ATTRIBUTE_INFORMATION: names keep their case. 255 and
            // "NTFS" are what programs know how to use.
            5 => {
                put(0, 0x2);
                put(4, 255);
                put(8, 8);
                b[12..20].copy_from_slice(b"N\0T\0F\0S\0");
                (20, 16)
            }
            // FILE_FS_SECTOR_SIZE_INFORMATION
            11 => {
                for (at, v) in [(0, 512), (4, 4096), (8, 4096), (12, 4096), (16, 3)] {
                    put(at, v);
                }
                (28, 28)
            }
            _ => {
                return self.no_class(0x49, class, "a volume information class");
            }
        };
        let room = room as u32;
        if room < least {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        let given = room.min(len);
        self.put(out, &b[..given as usize])?;
        let status = if given < len { STATUS_BUFFER_OVERFLOW } else { STATUS_SUCCESS };
        self.done(iosb, status, given.into())?;
        if given < len { Err(status) } else { Ok(()) }
    }
}

/// FILE_ATTRIBUTE_NORMAL says that there is no other.
fn shown(attributes: u8) -> u8 {
    if attributes == 0 { 0x80 } else { attributes }
}
