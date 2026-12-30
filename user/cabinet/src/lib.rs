//! gala's cabinet.dll: the File Decompression Interface (fdi.h), with which
//! installers unpack the cabinets they carry (ARCHITECTURE "cabinet"):
//! Chromium's mini_installer.exe takes its setup.exe out of one.
//!
//! The program does all input and output: it hands over callbacks for
//! memory and files, and is told of each file, for which it answers with a
//! handle to write to (or not). A cabinet is read as it is unpacked, a
//! block at a time, so its size does not matter to the memory used. What
//! is told when, the errors and their numbers are Windows'
//! (`cabinet_test`). galapkg reads the format (MSZIP, LZX, stored).
//!
//! Not here: cabinets that go on in others (a file that does is refused as
//! damaged, and the ledger says why), Quantum compression, truncating a
//! cabinet, making cabinets (FCI) and the compression functions of Windows
//! 8 (CreateCompressor, Decompress...): exports whose call is a row in the
//! ledger.

#![no_std]
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

extern crate alloc;

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::null;

use gala_heap as _;
use galapkg::cab::{Block, Compression, Entry, Error, Folder, Header, Reserve, Unpacker};

// The 32-bit build (SysWOW64) takes the memory routines, 64-bit
// division helpers and unwind personality from ntrt's x86 runtime
// (ARCHITECTURE "Plan: WOW64").
#[cfg(target_arch = "x86")]
use ntrt as _;

// The x64 build's memory routines come from gala's ntdll (as other DLLs
// on `alloc` take them).
#[cfg(not(target_arch = "x86"))]
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn strlen(s: *const u8) -> usize;
    // MSVC-target unwind tables reference it (gala's ntdll provides it).
    fn __CxxFrameHandler3();
    // The stack probe for frames over a page (ntdll exports it).
    fn __chkstk();
}

/// MSVC-target codegen references this marker symbol directly (ntrt's
/// x86 runtime defines it on x86).
#[cfg(not(target_arch = "x86"))]
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GalaRecordMissing(name: *const u8, length: usize, what: u32, detail: u64) -> u32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn ExitProcess(code: u32) -> !;
}

/// The ledger's kinds (GalaRecordMissing's codes).
const LEDGER_UNSUPPORTED: u32 = 2;
const LEDGER_OTHER: u32 = 5;

/// Records `cabinet.dll!<what>` in the ledger.
fn record(what: &[u8], kind: u32, detail: u64) {
    let mut name = [0u8; 120];
    let mut n = 0;
    for (to, &b) in name.iter_mut().zip(b"cabinet.dll!".iter().chain(what)) {
        *to = b;
        n += 1;
    }
    // SAFETY: a valid buffer.
    unsafe { GalaRecordMissing(name.as_ptr(), n, kind, detail) };
}

type Alloc = extern "C" fn(u32) -> *mut c_void;
type Free = extern "C" fn(*mut c_void);
type Open = extern "C" fn(*const u8, i32, i32) -> isize;
type Read = extern "C" fn(isize, *mut u8, u32) -> u32;
type Write = extern "C" fn(isize, *const u8, u32) -> u32;
type Close = extern "C" fn(isize) -> i32;
type Seek = extern "C" fn(isize, i32, i32) -> i32;
type Notify = extern "C" fn(i32, *mut Notification) -> isize;

/// ERF: an error's number (FDIERROR), what more there is to it, and
/// whether there was one.
#[repr(C)]
pub struct Erf {
    oper: i32,
    kind: i32,
    error: i32,
}

/// FDICABINETINFO.
#[repr(C)]
pub struct Info {
    size: u32,
    folders: u16,
    files: u16,
    set: u16,
    index: u16,
    reserve: i32,
    previous: i32,
    next: i32,
}

/// FDINOTIFICATION.
#[repr(C)]
pub struct Notification {
    cb: u32,
    psz1: *const u8,
    psz2: *const u8,
    psz3: *const u8,
    pv: *mut c_void,
    hf: isize,
    date: u16,
    time: u16,
    attributes: u16,
    set: u16,
    index: u16,
    folder: u16,
    error: i32,
}

/// FDINOTIFICATIONTYPE.
const CABINET_INFO: i32 = 0;
const COPY_FILE: i32 = 2;
const CLOSE_FILE_INFO: i32 = 3;
const ENUMERATE: i32 = 5;

/// FDIERROR.
const CABINET_NOT_FOUND: i32 = 1;
const NOT_A_CABINET: i32 = 2;
const UNKNOWN_CABINET_VERSION: i32 = 3;
const CORRUPT_CABINET: i32 = 4;
const ALLOC_FAIL: i32 = 5;
const BAD_COMPR_TYPE: i32 = 6;
const MDI_FAIL: i32 = 7;
const TARGET_FILE: i32 = 8;
const USER_ABORT: i32 = 11;

/// The runtime's `_O_RDONLY | _O_BINARY` and `_S_IREAD | _S_IWRITE`, with
/// which a cabinet is opened.
const OPEN_FLAGS: i32 = 0x8000;
const OPEN_MODE: i32 = 0x180;
const SEEK_SET: i32 = 0;

/// A file's attribute "run it once it is there" (`_A_EXEC`), told when the
/// file is closed instead of with the attributes.
const RUN: u16 = 0x40;

/// The bytes a name in a cabinet may have, its NUL included.
const NAME: usize = 256;

/// How much of what a folder's blocks became is kept: what the next one may
/// reach back into and a few blocks more, so that keeping it moves the
/// bytes once in a while instead of at every block.
const KEPT: usize = 5 * Unpacker::HISTORY;

/// Why a call failed: the program's error block tells.
struct Failure {
    oper: i32,
    kind: i32,
}

const fn failure(oper: i32) -> Failure {
    Failure { oper, kind: 0 }
}

/// A failure over what the cabinet holds, recorded with the place in it.
fn damaged(what: &[u8], place: u32) -> Failure {
    record(what, LEDGER_OTHER, place.into());
    failure(CORRUPT_CABINET)
}

/// What an HFDI points to, in memory the program gave: its callbacks and
/// where it reads errors.
struct Fdi {
    alive: u32,
    free: Option<Free>,
    open: Option<Open>,
    read: Option<Read>,
    write: Option<Write>,
    close: Option<Close>,
    seek: Option<Seek>,
    erf: *mut Erf,
}

const ALIVE: u32 = 0x4944_4647;

impl Fdi {
    /// The context a handle stands for.
    fn of<'a>(handle: *mut c_void) -> Option<&'a Fdi> {
        let fdi = handle.cast::<Fdi>();
        // SAFETY: the caller's HFDI: FDICreate's, or NULL.
        unsafe { (!fdi.is_null() && (*fdi).alive == ALIVE).then(|| &*fdi) }
    }

    /// Puts `f` where the program reads it.
    fn report(&self, f: &Failure) {
        // SAFETY: the program's error block, which outlives the context.
        unsafe { *self.erf = Erf { oper: f.oper, kind: f.kind, error: 1 } };
    }

    /// The cabinet of this name (NUL-terminated).
    fn cabinet(&self, name: &[u8]) -> Result<File<'_>, Failure> {
        let handle = self.open.map_or(-1, |open| open(name.as_ptr(), OPEN_FLAGS, OPEN_MODE));
        if handle == -1 {
            return Err(failure(CABINET_NOT_FOUND));
        }
        Ok(File { fdi: self, handle })
    }
}

/// A file the program opened, closed when it goes: a cabinet, or one being
/// written.
struct File<'a> {
    fdi: &'a Fdi,
    handle: isize,
}

impl File<'_> {
    /// Fills `buf` from where the file stands: the bytes there were.
    fn read(&self, buf: &mut [u8]) -> usize {
        match self.fdi.read.map(|read| read(self.handle, buf.as_mut_ptr(), buf.len() as u32)) {
            Some(n) if n as usize <= buf.len() => n as usize,
            _ => 0,
        }
    }

    /// The next `N` bytes, or None at the end.
    fn array<const N: usize>(&self) -> Option<[u8; N]> {
        let mut b = [0u8; N];
        (self.read(&mut b) == N).then_some(b)
    }

    /// Goes to `place`.
    fn go(&self, place: u32) -> Option<()> {
        let (seek, to) = (self.fdi.seek?, i32::try_from(place).ok()?);
        (seek(self.handle, to, SEEK_SET) != -1).then_some(())
    }

    /// Writes all of `data`.
    fn write(&self, data: &[u8]) -> Option<()> {
        let n = self.fdi.write?(self.handle, data.as_ptr(), data.len() as u32);
        (n as usize == data.len()).then_some(())
    }
}

impl Drop for File<'_> {
    fn drop(&mut self) {
        if let Some(close) = self.fdi.close {
            close(self.handle);
        }
    }
}

/// A name in a cabinet with its NUL.
struct Name {
    bytes: [u8; NAME],
    length: usize,
}

impl Name {
    const EMPTY: Name = Name { bytes: [0; NAME], length: 1 };

    /// The name at `place` of `file`, or None: no NUL where one must be.
    fn at(file: &File<'_>, place: u32) -> Option<Name> {
        file.go(place)?;
        let mut bytes = [0u8; NAME];
        let n = file.read(&mut bytes);
        let length = bytes[..n].iter().position(|&b| b == 0)? + 1;
        Some(Name { bytes, length })
    }
}

/// What a folder's blocks became so far, as far back as the next one may
/// reach.
struct Stream {
    folder: u16,
    unpacker: Unpacker,
    /// The blocks still to come, and where the next one is in the cabinet.
    blocks: u16,
    place: u32,
    /// The folder's data from `start` on.
    start: u32,
    out: Vec<u8>,
}

/// A cabinet's data blocks, read by a handle of their own.
struct Data<'a> {
    file: File<'a>,
    header: Header,
    reserve: Reserve,
    /// Where the folders' entries are.
    folders_at: u32,
    /// The folder the last file was in: the next one's data mostly follows.
    stream: Option<Stream>,
    /// A block's bytes as the cabinet has them.
    packed: Vec<u8>,
}

impl Data<'_> {
    /// Starts on folder `index`.
    fn begin(&mut self, index: u16) -> Result<Stream, Failure> {
        let size = Folder::SIZE as u32 + u32::from(self.reserve.folder);
        let place = self.folders_at + u32::from(index) * size;
        let folder = self.file.go(place).and_then(|()| self.file.array());
        let folder = Folder::parse(
            folder.ok_or_else(|| damaged(b"FDICopy: a folder's entry is not there", place))?,
        );
        let unpacker = Unpacker::new(folder.compression).map_err(|e| match folder.compression {
            _ if matches!(e, Error::OutOfMemory(_)) => failure(ALLOC_FAIL),
            Compression::Other(kind) => {
                record(b"FDICopy: unknown compression", LEDGER_OTHER, kind.into());
                failure(BAD_COMPR_TYPE)
            }
            Compression::Quantum => {
                record(b"FDICopy(Quantum compression)", LEDGER_UNSUPPORTED, place.into());
                failure(MDI_FAIL)
            }
            _ => {
                record(b"FDICopy: impossible compression", LEDGER_OTHER, place.into());
                failure(MDI_FAIL)
            }
        })?;
        self.file
            .go(folder.data_offset)
            .ok_or_else(|| damaged(b"FDICopy: a folder's data is not there", place))?;
        Ok(Stream {
            folder: index,
            unpacker,
            blocks: folder.blocks,
            place: folder.data_offset,
            start: 0,
            out: Vec::new(),
        })
    }

    /// Unpacks the stream's next block.
    fn next(&mut self, s: &mut Stream) -> Result<(), Failure> {
        let short = |s: &Stream| damaged(b"FDICopy: a data block is not there", s.place);
        if s.blocks == 0 {
            return Err(damaged(b"FDICopy: a file goes past its folder's data", s.place));
        }
        let mut head = [0u8; Block::SIZE + u8::MAX as usize];
        let head = &mut head[..Block::SIZE + usize::from(self.reserve.block)];
        if self.file.read(head) != head.len() {
            return Err(short(s));
        }
        let mut fixed = [0u8; Block::SIZE];
        fixed.copy_from_slice(&head[..Block::SIZE]);
        let block = Block::parse(fixed);
        let size = usize::from(block.packed);
        self.packed.clear();
        self.packed.try_reserve(size).map_err(|_| failure(ALLOC_FAIL))?;
        self.packed.resize(size, 0);
        if self.file.read(&mut self.packed) != size {
            return Err(short(s));
        }
        block
            .check(head, &self.packed)
            .map_err(|_| damaged(b"FDICopy: a data block's checksum is wrong", s.place))?;
        // Room for the block, once what no block reaches any more is gone.
        if s.out.len() + usize::from(block.unpacked) > KEPT {
            let gone = s.out.len().saturating_sub(Unpacker::HISTORY);
            s.out.drain(..gone);
            s.start += gone as u32;
        }
        let whole = s
            .unpacker
            .accepts(&block)
            .and_then(|()| s.unpacker.block(&self.packed, block.unpacked.into(), &mut s.out));
        whole.map_err(|e| {
            if matches!(e, Error::OutOfMemory(_)) {
                return failure(ALLOC_FAIL);
            }
            record(b"FDICopy: a data block does not unpack", LEDGER_OTHER, s.place.into());
            failure(MDI_FAIL)
        })?;
        s.blocks -= 1;
        s.place += (head.len() + size) as u32;
        Ok(())
    }

    /// Writes the file `entry` is about to `target`.
    fn write(&mut self, entry: &Entry, target: &File<'_>) -> Result<(), Failure> {
        let past = || damaged(b"FDICopy: a file goes past 4 GiB of its folder", entry.offset);
        let end = entry.offset.checked_add(entry.size).ok_or_else(past)?;
        let mut at = entry.offset;
        while at < end {
            // Files follow one another in a folder; for one that is behind
            // what is kept, the folder is unpacked from its start again.
            let mut s = match self.stream.take() {
                Some(s) if s.folder == entry.folder && s.start <= at => s,
                _ => self.begin(entry.folder)?,
            };
            loop {
                let have = s.start + s.out.len() as u32;
                if at < have {
                    let upto = end.min(have);
                    target
                        .write(&s.out[(at - s.start) as usize..(upto - s.start) as usize])
                        .ok_or(failure(TARGET_FILE))?;
                    at = upto;
                    break;
                }
                self.next(&mut s)?;
            }
            self.stream = Some(s);
        }
        Ok(())
    }
}

/// The program's side of FDICopy: it is told, and answers.
struct Program {
    notify: Notify,
    user: *mut c_void,
    set: u16,
    index: u16,
}

impl Program {
    /// Tells the program: `what`, with the fields `n` has. An answer of -1
    /// ends the copy.
    fn tell(&self, what: i32, n: &mut Notification) -> Result<isize, Failure> {
        match (self.notify)(what, n) {
            -1 => Err(failure(USER_ABORT)),
            answer => Ok(answer),
        }
    }

    /// A notification that says nothing yet.
    fn notification(&self) -> Notification {
        Notification {
            cb: 0,
            psz1: null(),
            psz2: null(),
            psz3: null(),
            pv: self.user,
            hf: 0,
            date: 0,
            time: 0,
            attributes: 0,
            set: self.set,
            index: self.index,
            folder: 0,
            error: 0,
        }
    }

    /// Tells the program where the file entries are read and how many are
    /// left; it may change both.
    fn enumerate(&self, place: &mut u32, left: &mut u16) -> Result<(), Failure> {
        let mut n = Notification { cb: *place, folder: *left, ..self.notification() };
        self.tell(ENUMERATE, &mut n)?;
        (*place, *left) = (n.cb, n.folder);
        Ok(())
    }
}

/// FDICopy of the cabinet `name` in `path` (which ends in a backslash; both
/// NUL-terminated).
fn copy(
    fdi: &Fdi,
    name: &[u8],
    path: &[u8],
    notify: Notify,
    user: *mut c_void,
) -> Result<(), Failure> {
    let mut full = Vec::new();
    full.try_reserve_exact(path.len() + name.len()).map_err(|_| failure(ALLOC_FAIL))?;
    full.extend_from_slice(&path[..path.len() - 1]);
    full.extend_from_slice(name);
    let list = fdi.cabinet(&full)?;
    let file = fdi.cabinet(&full)?;

    let header = list.array::<{ Header::SIZE }>().and_then(|b| Header::parse(&b).ok());
    let header = header.ok_or(failure(NOT_A_CABINET))?;
    if !header.known_version() {
        return Err(Failure { oper: UNKNOWN_CABINET_VERSION, kind: header.version.into() });
    }
    // The header's optional parts, one behind the other.
    let mut place = Header::SIZE as u32;
    let cut = || damaged(b"FDICopy: the header is cut short", Header::SIZE as u32);
    let mut reserve = Reserve::default();
    if header.flags & Header::RESERVES != 0 {
        reserve = Reserve::parse(list.array().ok_or_else(cut)?);
        place += Reserve::SIZE as u32 + u32::from(reserve.header);
    }
    let mut one_more = || -> Result<Name, Failure> {
        let name = Name::at(&list, place).ok_or_else(cut)?;
        place += name.length as u32;
        Ok(name)
    };
    if header.flags & Header::PREVIOUS != 0 {
        one_more()?;
        one_more()?;
    }
    let (next, disk) = match header.flags & Header::NEXT {
        0 => (Name::EMPTY, Name::EMPTY),
        _ => (one_more()?, one_more()?),
    };
    let mut data =
        Data { file, header, reserve, folders_at: place, stream: None, packed: Vec::new() };

    let program = Program { notify, user, set: header.set_id, index: header.index };
    program.tell(
        CABINET_INFO,
        &mut Notification {
            psz1: next.bytes.as_ptr(),
            psz2: disk.bytes.as_ptr(),
            psz3: path.as_ptr(),
            ..program.notification()
        },
    )?;
    let (mut place, mut left) = (header.files_at, header.files);
    program.enumerate(&mut place, &mut left)?;
    while left > 0 {
        while left > 0 {
            place = one(&program, &mut data, &list, place)?;
            left -= 1;
        }
        program.enumerate(&mut place, &mut left)?;
    }
    Ok(())
}

/// Offers the file whose entry is at `place`, and writes it when the program
/// wants it: the place of the next entry.
fn one(
    program: &Program,
    data: &mut Data<'_>,
    list: &File<'_>,
    place: u32,
) -> Result<u32, Failure> {
    let bad = || damaged(b"FDICopy: a file's entry is not there", place);
    let entry = list.go(place).and_then(|()| list.array::<{ Entry::SIZE }>()).ok_or_else(bad)?;
    let entry = Entry::parse(entry);
    let name = Name::at(list, place + Entry::SIZE as u32).ok_or_else(bad)?;
    let next = place + (Entry::SIZE + name.length) as u32;
    if entry.folder >= Entry::CONTINUED {
        record(b"FDICopy(a file goes on in another cabinet)", LEDGER_UNSUPPORTED, place.into());
        return Err(failure(CORRUPT_CABINET));
    }
    if entry.folder >= data.header.folders {
        // Windows passes over it without a word to the program.
        record(b"FDICopy: a file of a folder there is not", LEDGER_OTHER, place.into());
        return Ok(next);
    }
    let about = || Notification {
        psz1: name.bytes.as_ptr(),
        date: entry.date,
        time: entry.time,
        attributes: entry.attributes,
        folder: entry.folder,
        ..program.notification()
    };
    let handle = program.tell(COPY_FILE, &mut Notification { cb: entry.size, ..about() })?;
    if handle == 0 {
        return Ok(next);
    }
    let target = File { fdi: data.file.fdi, handle };
    data.write(&entry, &target)?;
    // The program closes it, with what it knows of its times.
    core::mem::forget(target);
    let done = program.tell(
        CLOSE_FILE_INFO,
        &mut Notification {
            cb: (entry.attributes & RUN != 0).into(),
            hf: handle,
            attributes: entry.attributes & !RUN,
            ..about()
        },
    )?;
    if done == 0 {
        return Err(failure(TARGET_FILE));
    }
    Ok(next)
}

/// A NUL-terminated string's bytes with the NUL (empty for NULL).
fn string<'a>(p: *const u8) -> &'a [u8] {
    if p.is_null() {
        return b"\0";
    }
    // SAFETY: the caller's NUL-terminated string.
    unsafe {
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(p, n + 1)
    }
}

/// FDICreate(...) -> HFDI.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub extern "C" fn FDICreate(
    alloc: Option<Alloc>,
    free: Option<Free>,
    open: Option<Open>,
    read: Option<Read>,
    write: Option<Write>,
    close: Option<Close>,
    seek: Option<Seek>,
    _cpu: i32,
    erf: *mut Erf,
) -> *mut c_void {
    let (Some(alloc), false) = (alloc, erf.is_null()) else {
        return core::ptr::null_mut();
    };
    // SAFETY: the caller's error block.
    unsafe { *erf = Erf { oper: 0, kind: 0, error: 0 } };
    let fdi = Fdi { alive: ALIVE, free, open, read, write, close, seek, erf };
    let handle = alloc(size_of::<Fdi>() as u32).cast::<Fdi>();
    if handle.is_null() {
        fdi.report(&failure(ALLOC_FAIL));
        return core::ptr::null_mut();
    }
    // SAFETY: the program's block of that size, for any use as malloc's are.
    unsafe { handle.write(fdi) };
    handle.cast()
}

/// FDIIsCabinet(fdi, file, info): whether a cabinet's header is where the
/// file stands, and what it says.
#[unsafe(no_mangle)]
pub extern "C" fn FDIIsCabinet(fdi: *mut c_void, file: isize, info: *mut Info) -> i32 {
    let Some(fdi) = Fdi::of(fdi) else {
        return 0;
    };
    // The program's own handle: it stays open.
    let file = core::mem::ManuallyDrop::new(File { fdi, handle: file });
    let header = file.array::<{ Header::SIZE }>().and_then(|b| Header::parse(&b).ok());
    let Some(h) = header else {
        return 0;
    };
    if !h.known_version() {
        fdi.report(&Failure { oper: UNKNOWN_CABINET_VERSION, kind: h.version.into() });
        return 0;
    }
    if !info.is_null() {
        // SAFETY: the caller's structure.
        unsafe {
            *info = Info {
                size: h.size,
                folders: h.folders,
                files: h.files,
                set: h.set_id,
                index: h.index,
                reserve: (h.flags & Header::RESERVES != 0).into(),
                previous: (h.flags & Header::PREVIOUS).into(),
                next: (h.flags & Header::NEXT).into(),
            }
        };
    }
    1
}

/// FDICopy(fdi, cabinet's name, its path, flags, notify, decrypt, user).
#[unsafe(no_mangle)]
pub extern "C" fn FDICopy(
    fdi: *mut c_void,
    cabinet: *const u8,
    path: *const u8,
    _flags: i32,
    notify: Option<Notify>,
    _decrypt: usize,
    user: *mut c_void,
) -> i32 {
    let (Some(fdi), Some(notify)) = (Fdi::of(fdi), notify) else {
        record(b"FDICopy(no context or no callback)", LEDGER_OTHER, 0);
        return 0;
    };
    match copy(fdi, string(cabinet), string(path), notify, user) {
        Ok(()) => 1,
        Err(f) => {
            fdi.report(&f);
            0
        }
    }
}

/// FDIDestroy(fdi).
#[unsafe(no_mangle)]
pub extern "C" fn FDIDestroy(fdi: *mut c_void) -> i32 {
    let Some(free) = Fdi::of(fdi).map(|f| f.free) else {
        return 0;
    };
    // SAFETY: FDICreate's block, no reference to which is left.
    unsafe { (*fdi.cast::<Fdi>()).alive = 0 };
    if let Some(free) = free {
        free(fdi);
    }
    1
}

// The rest of what Windows' exports: a call reports itself and ends the
// process.
gala_stubs::unimplemented_exports!("cabinet.dll":
    GetDllVersion DllGetVersion Extract DeleteExtractedFiles
    FCICreate FCIAddFile FCIFlushFolder FCIFlushCabinet FCIDestroy
    FDITruncateCabinet
    CreateCompressor SetCompressorInformation QueryCompressorInformation
    Compress ResetCompressor CloseCompressor
    CreateDecompressor SetDecompressorInformation QueryDecompressorInformation
    Decompress ResetDecompressor CloseDecompressor
);

/// DllMain (the entry point our link flags name).
#[unsafe(no_mangle)]
pub extern "system" fn mainCRTStartup(_instance: usize, _reason: u32, _reserved: usize) -> i32 {
    1
}

/// A panic is a bug (or the heap ran out): its location goes to the
/// ledger and the process ends with STATUS_STACK_BUFFER_OVERRUN
/// (fail-fast), as gala's other DLLs do.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let line = info.location().map_or(0, |l| l.line());
    record(b"panic lib.rs", LEDGER_OTHER, line.into());
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xc000_0409) }
}
