//! Named objects: `\BaseNamedObjects` and what it holds.
//!
//! A name is a row of a small table, gone with the object's last handle.
//! The directories are fixed: there is one session and no program here
//! makes directories of its own. Names compare as Windows' do, but only
//! ASCII letters have a case. An object's name is ASCII, too: another is a
//! gap.

use super::*;

const NAMES: usize = 12;
/// The longest name of an object: kernel32's names of a word and a GUID
/// fit.
const NAME: usize = 60;
/// The longest path in a system call: files' names are shorter still.
const PATH: usize = 200;

const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const OBJ_OPENIF: u32 = 0x80;

/// The namespace's directories and their parents; the first is the root.
const DIRECTORIES: [(u8, &str); 2] = [(0, ""), (0, "BaseNamedObjects")];

pub(super) const ANY_EVENT: Body = Body::Event { auto: false, signaled: false };
pub(super) const ANY_DIRECTORY: Body = Body::Directory(0);

/// What the generic rights mean (read, write, execute, all).
const EVENT_RIGHTS: [u32; 4] = [0x2_0001, 0x2_0002, 0x12_0000, 0x1f_0003];
pub(super) const THREAD_RIGHTS: [u32; 4] = [0x2_0048, 0x2_0433, 0x12_0800, 0x1f_ffff];
pub(super) const FILE_RIGHTS: [u32; 4] = [0x12_0089, 0x12_0116, 0x12_00a0, 0x1f_01ff];
const DIRECTORY_RIGHTS: [u32; 4] = [0x2_0003, 0x2_000c, 0x2_0003, 0xf_000f];
const MUTANT_RIGHTS: [u32; 4] = [0x2_0001, 0x2_0000, 0x12_0000, 0x1f_0001];
const SECTION_RIGHTS: [u32; 4] = [0x2_0005, 0x2_0002, 0x2_0008, 0xf_001f];

/// The access a handle gets.
pub(super) fn granted(access: u32, rights: [u32; 4]) -> u32 {
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    let mut out = access & 0x01ff_ffff;
    for (bit, right) in [31, 30, 29, 28].into_iter().zip(rights) {
        if access >> bit & 1 != 0 {
            out |= right;
        }
    }
    if access & MAXIMUM_ALLOWED != 0 { out | rights[3] } else { out }
}

/// A name or path on the stack.
pub(super) struct Text {
    units: [u16; PATH],
    len: usize,
}

impl Text {
    pub const EMPTY: Text = Text { units: [0; PATH], len: 0 };

    pub fn units(&self) -> &[u16] {
        &self.units[..self.len]
    }

    pub fn push(&mut self, c: u16) -> Call<()> {
        *self.units.get_mut(self.len).ok_or(STATUS_NAME_TOO_LONG)? = c;
        self.len += 1;
        Ok(())
    }

    pub fn push_ascii(&mut self, s: &[u8]) -> Call<()> {
        s.iter().try_for_each(|&b| self.push(b.into()))
    }
}

pub(super) fn upper(c: u16) -> u16 {
    if (0x61..=0x7a).contains(&c) { c - 32 } else { c }
}

/// Whether `s` is the ASCII `want`, in whatever case.
pub(super) fn is(s: &[u16], want: &str) -> bool {
    s.len() == want.len() && s.iter().zip(want.bytes()).all(|(&c, w)| upper(c) == upper(w.into()))
}

/// OBJECT_ATTRIBUTES, as far as it is read.
pub(super) struct Attributes {
    pub root: u64,
    pub flags: u32,
    pub name: Text,
}

impl Attributes {
    pub const NONE: Attributes = Attributes { root: 0, flags: 0, name: Text::EMPTY };
}

#[derive(Clone, Copy)]
struct Name {
    /// `u8::MAX`: the row is free.
    object: u8,
    directory: u8,
    len: u8,
    text: [u8; NAME],
}

impl Name {
    fn text(&self) -> &[u8] {
        &self.text[..usize::from(self.len)]
    }
}

pub(super) struct Names([Name; NAMES]);

impl Names {
    pub const NONE: Self =
        Names([Name { object: u8::MAX, directory: 0, len: 0, text: [0; NAME] }; NAMES]);

    fn find(&self, directory: u8, name: &[u16], any_case: bool) -> Option<u8> {
        let same = |(&a, &b): (&u8, &u16)| {
            let a = a.into();
            a == b || any_case && upper(a) == upper(b)
        };
        let row = self.0.iter().find(|n| {
            n.object != u8::MAX
                && n.directory == directory
                && n.text().len() == name.len()
                && n.text().iter().zip(name).all(same)
        });
        row.map(|n| n.object)
    }

    fn add(&mut self, object: u8, directory: u8, name: &[u16]) -> Call<()> {
        let row = self.0.iter_mut().find(|n| n.object == u8::MAX);
        let row = row.ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        let text = row.text.get_mut(..name.len()).ok_or(STATUS_NAME_TOO_LONG)?;
        for (to, &c) in text.iter_mut().zip(name) {
            *to = u8::try_from(c).ok().filter(u8::is_ascii).ok_or(STATUS_OBJECT_NAME_INVALID)?;
        }
        (row.object, row.directory, row.len) = (object, directory, name.len() as u8);
        Ok(())
    }

    /// The objects that have a name.
    pub fn objects(&self) -> impl Iterator<Item = u8> {
        self.0.iter().map(|n| n.object).filter(|&o| o != u8::MAX)
    }

    pub fn forget(&mut self, object: u8) {
        self.0.iter_mut().filter(|n| n.object == object).for_each(|n| n.object = u8::MAX);
    }
}

/// What a path of the namespace leads to.
enum Place<'t> {
    Directory(u8),
    /// A name in a directory, there or not.
    Name(u8, &'t [u16]),
}

/// Walks `path` from directory `at`.
fn walk(mut at: u8, path: &[u16]) -> Call<Place<'_>> {
    let mut parts = path.split(|&c| c == u16::from(b'\\')).peekable();
    while let Some(part) = parts.next() {
        if part.is_empty() {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let child = (1..).zip(&DIRECTORIES[1..]).find(|(_, d)| d.0 == at && is(part, d.1));
        match child {
            Some((d, _)) => at = d,
            None if parts.peek().is_none() => return Ok(Place::Name(at, part)),
            None => return Err(STATUS_OBJECT_PATH_NOT_FOUND),
        }
    }
    Ok(Place::Directory(at))
}

impl<P: Platform> Kernel<'_, P> {
    /// Reads the OBJECT_ATTRIBUTES at `at` to `out`, in the caller's frame:
    /// a result would be there twice.
    pub(super) fn attributes(&mut self, at: u64, out: &mut Attributes) -> Call<()> {
        let b: [u8; 48] = self.get(at)?;
        if u32_at(&b, 0) != Some(48) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        out.root = u64_at(&b, 8).unwrap_or(0);
        out.flags = u32_at(&b, 24).unwrap_or(0);
        let name = u64_at(&b, 16).unwrap_or(0);
        if name == 0 {
            return Ok(());
        }
        let b: [u8; 16] = self.get(name)?;
        let (len, room) = (u16_at(&b, 0).unwrap_or(0), u16_at(&b, 2).unwrap_or(0));
        if len % 2 != 0 || len > room {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let text = u64_at(&b, 8).unwrap_or(0);
        self.read_text(text, len.into(), &mut out.name)
    }

    /// Reads `len` bytes of UTF-16.
    pub(super) fn read_text(&mut self, at: u64, len: usize, out: &mut Text) -> Call<()> {
        if len / 2 > PATH {
            self.gap("a name longer than 200 characters");
            return Err(STATUS_NAME_TOO_LONG);
        }
        for n in 0..len as u64 / 2 {
            let unit = self.get(at.wrapping_add(2 * n))?;
            out.push(u16::from_le_bytes(unit))?;
        }
        Ok(())
    }

    /// Where the attributes' name leads.
    fn place<'t>(&self, a: &'t Attributes) -> Call<Place<'t>> {
        let name = a.name.units();
        let slash = u16::from(b'\\');
        if a.root != 0 {
            let (_, Body::Directory(d)) = self.body(a.root, 0)? else {
                return Err(STATUS_OBJECT_TYPE_MISMATCH);
            };
            return if name.first() == Some(&slash) {
                Err(STATUS_OBJECT_PATH_SYNTAX_BAD)
            } else if name.is_empty() {
                Ok(Place::Directory(d))
            } else {
                walk(d, name)
            };
        }
        match name {
            [first] if *first == slash => Ok(Place::Directory(0)),
            [first, rest @ ..] if *first == slash => walk(0, rest),
            _ => Err(STATUS_OBJECT_PATH_SYNTAX_BAD),
        }
    }

    pub(super) fn rights(body: &Body) -> [u32; 4] {
        match body {
            Body::Directory(_) => DIRECTORY_RIGHTS,
            Body::Section(_) => SECTION_RIGHTS,
            Body::Thread { .. } => THREAD_RIGHTS,
            Body::File(_) | Body::Console => FILE_RIGHTS,
            Body::Mutant { .. } => MUTANT_RIGHTS,
            _ => EVENT_RIGHTS, // a timer's and a semaphore's are the same bits
        }
    }

    /// A new object, named if the attributes say so, and its handle at
    /// `out`; or a handle to the one that has the name (OBJ_OPENIF).
    pub(super) fn create(&mut self, out: u64, access: u32, at: u64, body: Body) -> Call<()> {
        let access = granted(access, Self::rights(&body));
        let Some(object) = self.new_object(body) else {
            // What the body holds goes as an object's would.
            if let Body::Section(s) = body {
                self.space.let_go(s.store, s.hold());
            }
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        match self.name_it(object, at) {
            Ok(None) => self.give(out, object, access),
            Ok(Some(there)) => {
                self.release(object);
                self.same_type(there, &body)?;
                self.objects[usize::from(there)].refs += 1;
                self.give(out, there, access)?;
                Err(STATUS_OBJECT_NAME_EXISTS)
            }
            Err(e) => {
                self.release(object);
                Err(e)
            }
        }
    }

    /// Enters the object's name: the object that has it already, if that is
    /// what the caller wants then.
    fn name_it(&mut self, object: u8, attributes: u64) -> Call<Option<u8>> {
        if attributes == 0 {
            return Ok(None);
        }
        let mut a = Attributes::NONE;
        self.attributes(attributes, &mut a)?;
        if a.name.units().is_empty() {
            return Ok(None);
        }
        let there = match self.place(&a)? {
            Place::Directory(_) => return Err(STATUS_OBJECT_NAME_COLLISION),
            Place::Name(d, name) => {
                match self.names.find(d, name, a.flags & OBJ_CASE_INSENSITIVE != 0) {
                    Some(there) => there,
                    None => {
                        let added = self.names.add(object, d, name);
                        if added.is_err() {
                            self.gap("more than 12 named objects, or a name of one that is long or not ASCII");
                        }
                        return added.map(|()| None);
                    }
                }
            }
        };
        if a.flags & OBJ_OPENIF != 0 { Ok(Some(there)) } else { Err(STATUS_OBJECT_NAME_COLLISION) }
    }

    fn same_type(&self, object: u8, body: &Body) -> Call<()> {
        let there = &self.objects[usize::from(object)].body;
        if core::mem::discriminant(there) == core::mem::discriminant(body) {
            Ok(())
        } else {
            Err(STATUS_OBJECT_TYPE_MISMATCH)
        }
    }

    /// NtOpenEvent, NtOpenSection, NtOpenMutant and the like (out, access,
    /// attributes): an object of `body`'s type.
    pub(super) fn open(&mut self, out: u64, access: u32, at: u64, body: Body) -> Call<()> {
        let mut a = Attributes::NONE;
        self.attributes(at, &mut a)?;
        let access = granted(access, Self::rights(&body));
        let object = match self.place(&a)? {
            Place::Directory(d) => {
                let body = Body::Directory(d);
                let object = self.new_object(body).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
                // `release` below undoes this one.
                object
            }
            Place::Name(d, name) => {
                let object = self.names.find(d, name, a.flags & OBJ_CASE_INSENSITIVE != 0);
                let object = object.ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
                self.objects[usize::from(object)].refs += 1;
                object
            }
        };
        if let Err(e) = self.same_type(object, &body) {
            self.release(object);
            return Err(e);
        }
        self.give(out, object, access)
    }

    /// NtQueryObject(handle, class, out, length, returned).
    #[inline(never)]
    pub(super) fn query_object(&mut self, a: [u64; 4], rsp: u64) -> Call<()> {
        let returned = self.arg(rsp, 4)?;
        let [handle, class, out, room] = a;
        let class = class as u32;
        let h = self.handle(handle)?;
        match class {
            // OBJECT_BASIC_INFORMATION: no attributes, quotas or times.
            0 => {
                let handles = self.handles.iter().flatten().filter(|o| o.object() == h.object());
                let handles = handles.count() as u32;
                let pointers = u32::from(self.objects[usize::from(h.object())].refs);
                let mut b = [0u8; 56];
                b[4..8].copy_from_slice(&h.access().to_le_bytes());
                b[8..12].copy_from_slice(&handles.to_le_bytes());
                b[12..16].copy_from_slice(&pointers.to_le_bytes());
                self.answer(out, room as u32, returned, &b)
            }
            1 => {
                let mut text = Text::EMPTY;
                match self.objects[usize::from(h.object())].body {
                    Body::File(open) => self.files.path_of(open, true, &mut text)?,
                    Body::Directory(d) => {
                        text.push_ascii(b"\\")?;
                        text.push_ascii(DIRECTORIES[usize::from(d)].1.as_bytes())?;
                    }
                    _ => {
                        if let Some(n) = self.names.0.iter().find(|n| n.object == h.object()) {
                            let directory = DIRECTORIES[usize::from(n.directory)].1;
                            if !directory.is_empty() {
                                text.push_ascii(b"\\")?;
                                text.push_ascii(directory.as_bytes())?;
                            }
                            text.push_ascii(b"\\")?;
                            text.push_ascii(n.text())?;
                        }
                    }
                }
                let total = self.string(out, room, &text);
                let length = if text.units().is_empty() { 16 } else { 18 + 2 * text.units().len() };
                self.put_if(returned, &(length as u32).to_le_bytes())?;
                total
            }
            _ => self.no_class(0x10, class, "an object information class"),
        }
    }

    /// A UNICODE_STRING and, right behind it, its text and a terminator, to
    /// a buffer of `room` bytes. An empty one has no text.
    pub(super) fn string(&mut self, out: u64, room: u64, text: &Text) -> Call<()> {
        let units = text.units();
        let len = 2 * units.len() as u64;
        if room < if len == 0 { 16 } else { 18 + len } {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        let mut header = [0u8; 16];
        if len != 0 {
            header[..2].copy_from_slice(&(len as u16).to_le_bytes());
            header[2..4].copy_from_slice(&(len as u16 + 2).to_le_bytes());
            header[8..].copy_from_slice(&out.wrapping_add(16).to_le_bytes());
            self.put(out.wrapping_add(16 + len), &[0, 0])?;
        }
        self.put(out, &header)?;
        for (n, c) in (0..).zip(units) {
            self.put(out.wrapping_add(16 + 2 * n), &c.to_le_bytes())?;
        }
        Ok(())
    }
}
