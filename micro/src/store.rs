//! The files programs see: a small tree in a table, its files in flash
//! until something writes them, then in a few KiB of RAM. It outlives the
//! programs: what one writes the next one reads.
//!
//! `Files` is what a personality needs of it: names within directories
//! and bytes, no paths, handles or error numbers, so an NT file system
//! can stand on the same tree (`child` with `any_case`, its own path
//! walk and share modes).

/// An entry of the tree.
pub type Node = u8;
pub const ROOT: Node = 0;

const MAX_FILES: usize = 24;
pub const MAX_NAME: usize = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Exists,
    NameTooLong,
    /// Every entry is in use, or the RAM for contents.
    Full,
    NotEmpty,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub directory: bool,
    pub len: u64,
}

pub trait Files {
    fn child(&self, directory: Node, name: &[u8], any_case: bool) -> Option<Node>;
    /// The root is its own.
    fn parent(&self, node: Node) -> Node;
    fn name(&self, node: Node) -> &[u8];
    fn info(&self, node: Node) -> Info;
    /// The directory's first entry numbered `from` or higher.
    fn next(&self, directory: Node, from: Node) -> Option<Node>;
    fn create(&mut self, parent: Node, name: &[u8], directory: bool) -> Result<Node, Refused>;
    /// Its name goes now, itself when nobody holds it any more.
    fn remove(&mut self, node: Node) -> Result<(), Refused>;
    fn hold(&mut self, node: Node);
    fn release(&mut self, node: Node);
    /// How many bytes there were from `at` on.
    fn read(&self, node: Node, at: u64, out: &mut [u8]) -> usize;
    /// All of `data` or nothing.
    fn write(&mut self, node: Node, at: u64, data: &[u8]) -> Result<(), Refused>;
    fn resize(&mut self, node: Node, len: u64) -> Result<(), Refused>;
}

#[derive(Clone, Copy)]
enum Body<'a> {
    Free,
    Directory,
    Flash(&'a [u8]),
    /// Its bytes follow those of the entries before it.
    Ram(usize),
}

#[derive(Clone, Copy)]
struct Entry<'a> {
    body: Body<'a>,
    name: [u8; MAX_NAME],
    len: u8,
    /// None: removed, but held.
    parent: Option<Node>,
    holds: u8,
}

/// The tree, with `ROOM` bytes for what programs write.
pub struct Store<'a, const ROOM: usize> {
    entries: [Entry<'a>; MAX_FILES],
    ram: [u8; ROOM],
}

impl<const ROOM: usize> Default for Store<'_, ROOM> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a, const ROOM: usize> Store<'a, ROOM> {
    pub const fn new() -> Self {
        const FREE: Entry =
            Entry { body: Body::Free, name: [0; MAX_NAME], len: 0, parent: None, holds: 0 };
        let mut entries = [FREE; MAX_FILES];
        entries[0] = Entry { body: Body::Directory, parent: Some(ROOT), holds: 1, ..FREE };
        Store { entries, ram: [0; ROOM] }
    }

    /// A file that stays in flash, with the directories on its path.
    pub fn add(&mut self, path: &str, contents: &'a [u8]) -> Result<(), Refused> {
        let mut at = ROOT;
        let mut parts = path.split('/').filter(|p| !p.is_empty()).peekable();
        while let Some(part) = parts.next() {
            let last = parts.peek().is_none();
            at = match self.child(at, part.as_bytes(), false) {
                Some(n) if !last && self.info(n).directory => n,
                Some(_) => return Err(Refused::Exists),
                None => self.create(at, part.as_bytes(), !last)?,
            };
            if last {
                self.entries[usize::from(at)].body = Body::Flash(contents);
            }
        }
        Ok(())
    }

    fn entry(&self, node: Node) -> &Entry<'a> {
        &self.entries[usize::from(node) % MAX_FILES]
    }

    /// Bytes of RAM used by the entries before `node`.
    fn before(&self, node: usize) -> usize {
        self.entries[..node].iter().map(|e| if let Body::Ram(len) = e.body { len } else { 0 }).sum()
    }

    /// The file has `len` bytes in RAM from now on, new ones zero.
    fn set_len(&mut self, node: Node, len: u64) -> Result<(), Refused> {
        let node = usize::from(node) % MAX_FILES;
        let (start, used) = (self.before(node), self.before(MAX_FILES));
        let (old, flash) = match self.entries[node].body {
            Body::Ram(len) => (len, &[][..]),
            Body::Flash(data) => (0, data),
            _ => return Err(Refused::Exists),
        };
        let len = usize::try_from(len).map_err(|_| Refused::Full)?;
        if len > ROOM - (used - old) {
            return Err(Refused::Full);
        }
        self.ram.copy_within(start + old..used, start + len);
        if len > old {
            let (kept, new) =
                self.ram[start + old..start + len].split_at_mut(flash.len().min(len - old));
            kept.copy_from_slice(&flash[..kept.len()]);
            new.fill(0);
        }
        self.entries[node].body = Body::Ram(len);
        Ok(())
    }

    fn free_if_gone(&mut self, node: Node) {
        let e = self.entry(node);
        if e.parent.is_none() && e.holds == 0 {
            if let Body::Ram(_) = e.body {
                // Shorter always fits.
                let _ = self.set_len(node, 0);
            }
            self.entries[usize::from(node) % MAX_FILES].body = Body::Free;
        }
    }
}

impl<const ROOM: usize> Files for Store<'_, ROOM> {
    fn child(&self, directory: Node, name: &[u8], any_case: bool) -> Option<Node> {
        let same = |&n: &Node| {
            let own = self.name(n);
            own == name || any_case && own.eq_ignore_ascii_case(name)
        };
        (1..MAX_FILES as Node).filter(|&n| self.next(directory, n) == Some(n)).find(same)
    }

    fn parent(&self, node: Node) -> Node {
        self.entry(node).parent.unwrap_or(ROOT)
    }

    fn name(&self, node: Node) -> &[u8] {
        let e = self.entry(node);
        e.name.get(..usize::from(e.len)).unwrap_or(&[])
    }

    fn info(&self, node: Node) -> Info {
        let len = match self.entry(node).body {
            Body::Flash(data) => data.len(),
            Body::Ram(len) => len,
            Body::Directory | Body::Free => 0,
        };
        Info { directory: matches!(self.entry(node).body, Body::Directory), len: len as u64 }
    }

    fn next(&self, directory: Node, from: Node) -> Option<Node> {
        (from.max(1)..MAX_FILES as Node).find(|&n| {
            let e = self.entry(n);
            !matches!(e.body, Body::Free) && e.parent == Some(directory)
        })
    }

    fn create(&mut self, parent: Node, name: &[u8], directory: bool) -> Result<Node, Refused> {
        if name.len() > MAX_NAME {
            return Err(Refused::NameTooLong);
        }
        if self.child(parent, name, false).is_some() {
            return Err(Refused::Exists);
        }
        let free = self.entries.iter().position(|e| matches!(e.body, Body::Free));
        let n = free.ok_or(Refused::Full)?;
        let mut own = [0; MAX_NAME];
        own[..name.len()].copy_from_slice(name);
        let body = if directory { Body::Directory } else { Body::Ram(0) };
        self.entries[n] =
            Entry { body, name: own, len: name.len() as u8, parent: Some(parent), holds: 0 };
        Ok(n as Node)
    }

    fn remove(&mut self, node: Node) -> Result<(), Refused> {
        if node == ROOT || self.next(node, 0).is_some() {
            return Err(Refused::NotEmpty);
        }
        self.entries[usize::from(node) % MAX_FILES].parent = None;
        self.free_if_gone(node);
        Ok(())
    }

    fn hold(&mut self, node: Node) {
        let e = &mut self.entries[usize::from(node) % MAX_FILES];
        e.holds = e.holds.saturating_add(1);
    }

    fn release(&mut self, node: Node) {
        let e = &mut self.entries[usize::from(node) % MAX_FILES];
        e.holds = e.holds.saturating_sub(1);
        self.free_if_gone(node);
    }

    fn read(&self, node: Node, at: u64, out: &mut [u8]) -> usize {
        let data = match self.entry(node).body {
            Body::Flash(data) => data,
            Body::Ram(len) => {
                let start = self.before(usize::from(node));
                &self.ram[start..start + len]
            }
            Body::Directory | Body::Free => &[],
        };
        let data = usize::try_from(at).ok().and_then(|at| data.get(at..)).unwrap_or(&[]);
        let n = data.len().min(out.len());
        out[..n].copy_from_slice(&data[..n]);
        n
    }

    fn write(&mut self, node: Node, at: u64, data: &[u8]) -> Result<(), Refused> {
        let end = at.checked_add(data.len() as u64).ok_or(Refused::Full)?;
        // Also what moves a file from flash to RAM.
        self.set_len(node, end.max(self.info(node).len))?;
        let start = self.before(usize::from(node)) + at as usize;
        self.ram[start..start + data.len()].copy_from_slice(data);
        Ok(())
    }

    fn resize(&mut self, node: Node, len: u64) -> Result<(), Refused> {
        self.set_len(node, len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text<'b>(s: &Store<'_, 32>, n: Node, buf: &'b mut [u8; 40]) -> &'b [u8] {
        let len = s.read(n, 0, buf);
        &buf[..len]
    }

    #[test]
    fn files_move_to_ram_and_keep_apart() {
        let mut s = Store::<32>::new();
        s.add("/etc/motd", b"from flash").unwrap();
        s.add("/a", b"aaa").unwrap();
        let etc = s.child(ROOT, b"etc", false).unwrap();
        let motd = s.child(etc, b"MOTD", true).unwrap();
        let a = s.child(ROOT, b"a", false).unwrap();
        assert_eq!(s.child(etc, b"MOTD", false), None);
        let b = s.create(ROOT, b"b", false).unwrap();
        let mut buf = [0; 40];
        s.write(b, 2, b"bb").unwrap();
        s.write(a, 3, b"AAA").unwrap();
        s.write(motd, 0, b"in RAM!").unwrap();
        assert_eq!(text(&s, a, &mut buf), b"aaaAAA");
        assert_eq!(text(&s, b, &mut buf), b"\0\0bb");
        assert_eq!(text(&s, motd, &mut buf), b"in RAM!ash");
        assert_eq!(s.write(b, 0, &[1; 17]), Err(Refused::Full));
        assert_eq!(s.write(b, u64::MAX, &[1]), Err(Refused::Full));
        // Removed while held: gone from the tree, still readable.
        s.hold(a);
        s.remove(a).unwrap();
        assert_eq!(s.child(ROOT, b"a", false), None);
        assert_eq!(text(&s, a, &mut buf), b"aaaAAA");
        s.release(a);
        s.write(b, 0, &[1; 17]).unwrap();
        assert_eq!(text(&s, motd, &mut buf), b"in RAM!ash");
        assert_eq!(s.remove(etc), Err(Refused::NotEmpty));
        s.resize(b, 1).unwrap();
        assert_eq!(text(&s, b, &mut buf), [1]);
        assert_eq!(text(&s, motd, &mut buf), b"in RAM!ash");
    }
}
