//! The system font collection: Selawik and Noto's families for the scripts
//! it has not got (`OWN_FONTS`), their fonts, faces, files, the local file loader, file streams and localized
//! strings, all static (see the crate documentation).

use crate::{
    E_INVALIDARG, E_NOTIMPL, E_POINTER, HResult, Iid, S_OK, VTable, guid, missing, query, reached,
    vt,
};
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicUsize, Ordering};

const IID_COLLECTION: Iid =
    guid(0xa84cee02, 0x3eea, 0x4eee, [0xa8, 0x27, 0x87, 0xc1, 0xa0, 0x2a, 0x0f, 0xcc]);
const IID_FAMILY: Iid =
    guid(0xda20d8ef, 0x812a, 0x4c43, [0x98, 0x02, 0x62, 0xec, 0x4a, 0xbd, 0x7a, 0xdd]);
const IID_FONT_LIST: Iid =
    guid(0x1a0d8438, 0x1d97, 0x4ec1, [0xae, 0xf9, 0xa2, 0xfb, 0x86, 0xed, 0x6a, 0xcb]);
const IID_FONT: Iid =
    guid(0xacd16696, 0x8c14, 0x4f5d, [0x87, 0x7e, 0xfe, 0x3f, 0xc1, 0xd3, 0x27, 0x37]);
const IID_STRINGS: Iid =
    guid(0x08256209, 0x099a, 0x4b34, [0xb8, 0x6d, 0xc2, 0x2b, 0x11, 0x0e, 0x77, 0x71]);
const IID_FACE: Iid =
    guid(0x5f49804d, 0x7024, 0x4d43, [0xbf, 0xa9, 0xd2, 0x59, 0x84, 0xf5, 0x38, 0x49]);
/// IDWriteFontFace1 and IDWriteFontFace2.
const IID_FACE1: Iid =
    guid(0xa71efdb4, 0x9fdb, 0x4838, [0xad, 0x90, 0xcf, 0xc3, 0xbe, 0x8c, 0x3d, 0xaf]);
const IID_FACE2: Iid =
    guid(0xd8b768ff, 0x64bc, 0x4e66, [0x98, 0x2b, 0xec, 0x8e, 0x87, 0xf6, 0x93, 0xf7]);
const IID_FILE: Iid =
    guid(0x739d886a, 0xcef5, 0x47dc, [0x87, 0x69, 0x1a, 0x8b, 0x41, 0xbe, 0xbb, 0xb0]);
const IID_FILE_LOADER: Iid =
    guid(0x727cad4e, 0xd6af, 0x4c9e, [0x8a, 0x08, 0xd6, 0x95, 0xb1, 0x1c, 0xaa, 0x49]);
const IID_LOCAL_LOADER: Iid =
    guid(0xb2d9f3ec, 0xc9fe, 0x4a11, [0xa2, 0xec, 0xd8, 0x62, 0x08, 0xf7, 0xc0, 0xa2]);
const IID_STREAM: Iid =
    guid(0x6d4865fe, 0x0ab8, 0x4d91, [0x8f, 0x62, 0x5d, 0xd6, 0xbe, 0x34, 0xa3, 0xe0]);

/// DWRITE_E_NOFONT.
const DWRITE_E_NOFONT: HResult = 0x8898_5002_u32 as i32;
/// E_NOT_SUFFICIENT_BUFFER.
const E_NOT_SUFFICIENT_BUFFER: HResult = 0x8007_007a_u32 as i32;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetProcessHeap() -> usize;
    fn HeapAlloc(heap: usize, flags: u32, size: usize) -> *mut u8;
    fn HeapFree(heap: usize, flags: u32, p: *mut u8) -> i32;
    fn GetWindowsDirectoryW(buf: *mut u16, size: u32) -> u32;
    fn CreateFileW(
        path: *const u16,
        access: u32,
        share: u32,
        sa: *const c_void,
        disposition: u32,
        flags: u32,
        template: usize,
    ) -> isize;
    fn GetFileSizeEx(h: isize, size: *mut i64) -> i32;
    fn ReadFile(h: isize, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> i32;
    fn CloseHandle(h: isize) -> i32;
    fn GetLastError() -> u32;
    fn SwitchToThread() -> i32;
}

/// UTF-16 of an ASCII string, at compile time.
const fn wide<const N: usize>(s: &str) -> [u16; N] {
    let b = s.as_bytes();
    let mut out = [0u16; N];
    let mut i = 0;
    while i < b.len() && i < N {
        out[i] = b[i] as u16;
        i += 1;
    }
    out
}

/// A font of gala's: its file in `%SystemRoot%\\Fonts`, its family, weight
/// and names. All are upright and of normal width.
struct Own {
    file: &'static str,
    family: usize,
    weight: u32,
    face: &'static str,
    full: &'static str,
    ps: &'static str,
}

const fn own(
    file: &'static str,
    family: usize,
    (weight, face): (u32, &'static str),
    (full, ps): (&'static str, &'static str),
) -> Own {
    Own { file, family, weight, face, full, ps }
}

const R: (u32, &str) = (400, "Regular");
const B: (u32, &str) = (700, "Bold");

/// The families, in the order a character is looked for: Selawik (Latin),
/// which stands in for Windows' own faces, then the scripts' fonts, then
/// the emoji's, which stands in for Segoe UI Emoji.
const FAMILIES: usize = 6;
const FAMILY_TEXT: [&str; FAMILIES] = [
    "Selawik",
    "Noto Sans",
    "Noto Sans Arabic",
    "Noto Sans Hebrew",
    "Noto Sans Thai",
    "Twemoji Mozilla",
];
const EMOJI: usize = 5;
/// Each family's first font, and past the last one the end.
const FIRST: [usize; FAMILIES + 1] = [0, 4, 6, 8, 10, 12, FONTS];

pub(crate) const FONTS: usize = 13;
const OWN_FONTS: [Own; FONTS] = [
    own("selawksl.ttf", 0, (350, "SemiLight"), ("Selawik Semilight", "Selawik-Semilight")),
    own("selawk.ttf", 0, R, ("Selawik", "Selawik-Regular")),
    own("selawksb.ttf", 0, (600, "SemiBold"), ("Selawik Semibold", "Selawik-Semibold")),
    own("selawkb.ttf", 0, B, ("Selawik Bold", "Selawik-Bold")),
    own("NotoSans-Regular.ttf", 1, R, ("Noto Sans Regular", "NotoSans-Regular")),
    own("NotoSans-Bold.ttf", 1, B, ("Noto Sans Bold", "NotoSans-Bold")),
    own("NotoSansArabic-Regular.ttf", 2, R, ("Noto Sans Arabic Regular", "NotoSansArabic-Regular")),
    own("NotoSansArabic-Bold.ttf", 2, B, ("Noto Sans Arabic Bold", "NotoSansArabic-Bold")),
    own("NotoSansHebrew-Regular.ttf", 3, R, ("Noto Sans Hebrew Regular", "NotoSansHebrew-Regular")),
    own("NotoSansHebrew-Bold.ttf", 3, B, ("Noto Sans Hebrew Bold", "NotoSansHebrew-Bold")),
    own("NotoSansThai-Regular.ttf", 4, R, ("Noto Sans Thai Regular", "NotoSansThai-Regular")),
    own("NotoSansThai-Bold.ttf", 4, B, ("Noto Sans Thai Bold", "NotoSansThai-Bold")),
    own("Twemoji.Mozilla.ttf", EMOJI, R, ("Twemoji Mozilla", "TwemojiMozilla")),
];
/// The regular face: what a family's best match falls back to.
const REGULAR: usize = 1;

// ---- Font files -------------------------------------------------------

/// The longest path a font file is kept under, its NUL included.
const PATH_MAX: usize = 280;

/// How many files a program may reference by path. A Word startup
/// references 484 of them, one per font its own install put in the
/// font directory (ARCHITECTURE "DirectWrite"); past this the table is
/// full and says so with a row of its own, rather than growing with
/// every call a program makes.
const REFERENCED_FILES: usize = 1024;

/// What a file holds, as `Analyze` reports it: not looked at yet, a
/// TrueType font, an OpenType/TrueType collection (`ttcf`), a file with
/// no font gala can read in it, or a file with nothing in it at all.
const KIND_UNREAD: u8 = 0;
const KIND_TRUETYPE: u8 = 1;
const KIND_COLLECTION: u8 = 2;
const KIND_NOT_A_FONT: u8 = 3;
const KIND_EMPTY: u8 = 4;

/// The Win32 errors an open fails with when the file is not there;
/// Windows answers DWRITE_E_FILENOTFOUND for each of them and
/// DWRITE_E_FILEACCESS for every other error, a directory's included
/// (measured, `dwrite_test` step 12).
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;

/// A slot's bookkeeping: whether its data is read (0 not read, 1 being
/// read, 2 read, 3 unreadable) and where it is, what the file holds and
/// with how many faces, and the tag the file begins with -- which is
/// the detail of the row for a file that is no font, so a run says what
/// kind of file a program handed DirectWrite instead.
struct Cells {
    state: AtomicU8,
    data: AtomicPtr<u8>,
    len: AtomicUsize,
    kind: AtomicU8,
    faces: AtomicU32,
    tag: AtomicU32,
}

impl Cells {
    const fn new() -> Self {
        Cells {
            state: AtomicU8::new(0),
            data: AtomicPtr::new(core::ptr::null_mut()),
            len: AtomicUsize::new(0),
            kind: AtomicU8::new(KIND_UNREAD),
            faces: AtomicU32::new(0),
            tag: AtomicU32::new(0),
        }
    }
}

/// Gala's own fonts: slots 0..FONTS, whose objects are static.
static OWN: [Cells; FONTS] = [const { Cells::new() }; FONTS];

/// A file a program referenced by path: the three objects that stand for
/// it (each one's `index` is this slot, as every object of a font's is),
/// its reference key, its bookkeeping and the path itself. One block per
/// path, never freed -- as nothing gala's DirectWrite hands out is.
#[repr(C)]
struct Referenced {
    file: Indexed,
    face: Indexed,
    stream: Indexed,
    key: u32,
    cells: Cells,
    path_len: usize,
    path: [u16; PATH_MAX],
}

static REFERENCED: [AtomicPtr<Referenced>; REFERENCED_FILES] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; REFERENCED_FILES];
/// How many slots of `REFERENCED` are taken, and the lock a reference
/// takes one under (`file_by_path` is the only writer).
static TAKEN: AtomicUsize = AtomicUsize::new(0);
static TAKING: AtomicBool = AtomicBool::new(false);

/// Slot `i`'s referenced file, if it is one (`i >= FONTS`).
fn referenced(i: usize) -> Option<&'static Referenced> {
    let p = REFERENCED.get(i.checked_sub(FONTS)?)?.load(Ordering::Acquire);
    if p.is_null() {
        return None;
    }
    // SAFETY: a block this module allocated, wrote whole and never frees.
    Some(unsafe { &*p })
}

/// Slot `i`'s bookkeeping.
fn cells(i: usize) -> Option<&'static Cells> {
    match OWN.get(i) {
        Some(c) => Some(c),
        None => Some(&referenced(i)?.cells),
    }
}

/// Slot `i`'s path, NUL-terminated; its length in characters. Gala's own
/// fonts are `%SystemRoot%\Fonts\<file>`; a referenced file keeps the
/// path it was referenced with.
fn path(i: usize, out: &mut [u16; PATH_MAX]) -> usize {
    if i >= FONTS {
        let Some(r) = referenced(i) else { return 0 };
        out[..=r.path_len].copy_from_slice(&r.path[..=r.path_len]);
        return r.path_len;
    }
    // SAFETY: our buffer.
    let mut n = unsafe { GetWindowsDirectoryW(out.as_mut_ptr(), 200) } as usize;
    if n == 0 || n >= 200 {
        n = 0;
        for &c in b"C:\\Windows" {
            out[n] = u16::from(c);
            n += 1;
        }
    }
    for &c in b"\\Fonts\\".iter().chain(OWN_FONTS[i].file.as_bytes()) {
        out[n] = u16::from(c);
        n += 1;
    }
    out[n] = 0;
    n
}

/// Opens `path` for reading, or the Win32 error that says why not.
fn open_path(path: *const u16) -> Result<isize, u32> {
    const GENERIC_READ: u32 = 0x8000_0000;
    // SAFETY: a NUL-terminated path; plain calls.
    unsafe {
        let h = CreateFileW(path, GENERIC_READ, 1, core::ptr::null(), 3, 0x80, 0);
        if h == -1 { Err(GetLastError()) } else { Ok(h) }
    }
}

/// Reads slot `i`'s file whole into the process heap.
fn read(i: usize) -> Option<(*mut u8, usize)> {
    let mut p = [0u16; PATH_MAX];
    if path(i, &mut p) == 0 {
        return None;
    }
    let h = open_path(p.as_ptr()).ok()?;
    // SAFETY: plain calls on our handle and buffer.
    unsafe {
        let mut size = 0i64;
        let ok = GetFileSizeEx(h, &mut size) != 0 && (1..64 << 20).contains(&size);
        let buf =
            if ok { HeapAlloc(GetProcessHeap(), 0, size as usize) } else { core::ptr::null_mut() };
        let mut done = 0u32;
        let read = !buf.is_null()
            && ReadFile(h, buf, size as u32, &mut done, core::ptr::null_mut()) != 0
            && done as i64 == size;
        CloseHandle(h);
        if !read {
            if !buf.is_null() {
                HeapFree(GetProcessHeap(), 0, buf);
            }
            return None;
        }
        Some((buf, size as usize))
    }
}

/// Slot `i`'s file contents (read on first use).
pub fn data(i: usize) -> Option<&'static [u8]> {
    let c = cells(i)?;
    loop {
        match c.state.load(Ordering::Acquire) {
            2 => {
                let (p, n) = (c.data.load(Ordering::Acquire), c.len.load(Ordering::Acquire));
                // SAFETY: a heap block of `n` bytes, never freed or written.
                return Some(unsafe { core::slice::from_raw_parts(p, n) });
            }
            3 => return None,
            0 if c.state.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_ok() => {
                match read(i) {
                    Some((p, n)) => {
                        c.data.store(p, Ordering::Release);
                        c.len.store(n, Ordering::Release);
                        c.state.store(2, Ordering::Release);
                    }
                    None => {
                        if i < FONTS {
                            missing(b"dwrite.dll!font of the system not read", i as u64);
                        } else {
                            // The path was opened when it was referenced,
                            // so this is the file changing under the
                            // program: `events=file` names it.
                            missing(b"dwrite.dll!font file could not be read", 0);
                        }
                        c.state.store(3, Ordering::Release);
                    }
                }
            }
            _ => {
                // SAFETY: plain call.
                unsafe { SwitchToThread() };
            }
        }
    }
}

pub(crate) fn face(i: usize) -> Option<ttf_parser::Face<'static>> {
    ttf_parser::Face::parse(data(i)?, 0).ok()
}

/// What a file holds, by its first 12 bytes and its length: a TrueType
/// font (sfnt version 1.0, or `true`), an OpenType/TrueType collection
/// (`ttcf`, whose header counts its faces), a file with nothing in it,
/// or no font at all -- with the number of faces and the tag it begins
/// with. Measured on Windows: a file's contents decide what it is and
/// its name decides nothing (a font under any name is taken, a file
/// that is no font is taken as a reference and refused as a face), and
/// a file too short to hold the table directory it declares is no font
/// either.
fn sniff(header: &[u8], size: i64) -> (u8, u32, u32) {
    if size == 0 {
        return (KIND_EMPTY, 0, 0);
    }
    let mut first = [0u8; 4];
    for (k, b) in header.iter().take(4).enumerate() {
        first[k] = *b;
    }
    let tag = u32::from_be_bytes(first);
    if header.len() < 12 {
        return (KIND_NOT_A_FONT, 0, tag);
    }
    let be16 = |at: usize| u32::from(u16::from_be_bytes([header[at], header[at + 1]]));
    let be32 = |at: usize| {
        u32::from_be_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
    };
    match tag {
        // DWRITE_FONT_FILE_TYPE_TRUETYPE: a table directory of
        // `numTables` 16-byte records must fit in the file.
        0x0001_0000 | 0x7472_7565 => {
            let need = 12 + 16 * i64::from(be16(4));
            if need <= size { (KIND_TRUETYPE, 1, tag) } else { (KIND_NOT_A_FONT, 0, tag) }
        }
        // DWRITE_FONT_FILE_TYPE_OPENTYPE_COLLECTION: `numFonts` offsets.
        0x7474_6366 => {
            let faces = be32(8);
            let need = 12 + 4 * i64::from(faces);
            if faces >= 1 && need <= size {
                (KIND_COLLECTION, faces, tag)
            } else {
                (KIND_NOT_A_FONT, 0, tag)
            }
        }
        _ => (KIND_NOT_A_FONT, 0, tag),
    }
}

/// What slot `i`'s file holds, how many faces it has and the tag it
/// begins with. Gala's own fonts are TrueType with one face; a
/// referenced file was looked at when it was referenced.
fn kind_of(i: usize) -> (u8, u32, u32) {
    if i < FONTS {
        return (KIND_TRUETYPE, 1, 0x0001_0000);
    }
    match cells(i) {
        Some(c) => (
            c.kind.load(Ordering::Acquire),
            c.faces.load(Ordering::Acquire),
            c.tag.load(Ordering::Acquire),
        ),
        None => (KIND_NOT_A_FONT, 0, 0),
    }
}

/// `path`'s length in characters, up to `PATH_MAX`.
fn path_length(p: *const u16) -> usize {
    let mut n = 0;
    // SAFETY: the caller's NUL-terminated path.
    while n < PATH_MAX && unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    n
}

/// Whether `p` (of `n` characters) and `other` are the same path, as
/// Windows compares them (case-insensitively, ASCII).
fn same_path(other: &[u16], p: *const u16, n: usize) -> bool {
    if other.len() != n {
        return false;
    }
    // SAFETY: the caller's path of `n` characters.
    other.iter().enumerate().all(|(k, &c)| lower(c) == lower(unsafe { *p.add(k) }))
}

/// The font file object for `path`, which may be any file the machine
/// has: `CreateFontFileReference` opens the path and takes whatever is
/// there, and the file's contents decide what it is later, at `Analyze`
/// and `CreateFontFace` (measured on Windows, `dwrite_test` step 12).
/// A path one of gala's own fonts is at gives that font's static file;
/// any other takes a slot of its own, keyed by the path, whose file is
/// opened now -- so the run's `file` events name every font file a
/// program asked for -- and read when a face wants its glyphs.
pub fn file_by_path(p: *const u16) -> Result<*const c_void, HResult> {
    let n = path_length(p);
    if n == 0 || n >= PATH_MAX {
        // An empty path is DWRITE_E_FILENOTFOUND on Windows (its open
        // fails with ERROR_PATH_NOT_FOUND), and one longer than any
        // path gala keeps cannot be opened here at all.
        missing(b"dwrite.dll!CreateFontFileReference(path length)", n as u64);
        return Err(crate::DWRITE_E_FILENOTFOUND);
    }
    let h = match open_path(p) {
        Ok(h) => h,
        Err(e) => {
            // The row counts them by Win32 error; `events=file` names
            // the paths, one event per open this call made.
            return Err(if e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND {
                missing(b"dwrite.dll!CreateFontFileReference(no such file)", u64::from(e));
                crate::DWRITE_E_FILENOTFOUND
            } else {
                missing(b"dwrite.dll!CreateFontFileReference(file not opened)", u64::from(e));
                crate::DWRITE_E_FILEACCESS
            });
        }
    };
    let mut header = [0u8; 12];
    let mut size = 0i64;
    let mut done = 0u32;
    // SAFETY: plain calls on our handle and buffer.
    let looked = unsafe {
        let sized = GetFileSizeEx(h, &mut size) != 0;
        let read = ReadFile(h, header.as_mut_ptr(), 12, &mut done, core::ptr::null_mut()) != 0;
        CloseHandle(h);
        sized && read
    };
    if !looked {
        // A handle that is open and gives no bytes is not a file whose
        // contents can decide anything: a directory on Windows never
        // opens at all (DWRITE_E_FILEACCESS), which is the answer here.
        missing(b"dwrite.dll!CreateFontFileReference(file not read)", 0);
        return Err(crate::DWRITE_E_FILEACCESS);
    }
    for i in 0..FONTS {
        let mut own = [0u16; PATH_MAX];
        let len = path(i, &mut own);
        if same_path(&own[..len], p, n) {
            return Ok(file_obj(i));
        }
    }
    let (kind, faces, tag) = sniff(&header[..done as usize], size);
    slot_for_path(p, n, kind, faces, tag)
}

/// The slot of the file at `path` (`n` characters), taking a new one
/// with that file's kind if no slot has that path yet.
fn slot_for_path(
    p: *const u16,
    n: usize,
    kind: u8,
    faces: u32,
    tag: u32,
) -> Result<*const c_void, HResult> {
    let _taking = Taking::lock();
    let found = (0..TAKEN.load(Ordering::Acquire)).find_map(|k| {
        let r = referenced(FONTS + k)?;
        same_path(&r.path[..r.path_len], p, n).then_some(FONTS + k)
    });
    let taken = match found {
        Some(i) => Ok(i),
        None => take_slot(p, n, Cells::new(), (kind, faces, tag)),
    };
    taken.map(file_obj)
}

/// `TAKING` held, until dropped.
struct Taking;

impl Taking {
    fn lock() -> Taking {
        while TAKING
            .compare_exchange_weak(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            // SAFETY: a plain call while another thread holds the lock.
            unsafe { SwitchToThread() };
        }
        Taking
    }
}

impl Drop for Taking {
    fn drop(&mut self) {
        TAKING.store(false, Ordering::Release);
    }
}

/// Takes the next free slot for the file at the path of `n` characters
/// (0: none, `cells` hold a loader's bytes) with what it holds (kind,
/// faces, tag), or says why not. Called with `TAKING` held.
fn take_slot(
    p: *const u16,
    n: usize,
    cells: Cells,
    (kind, faces, tag): (u8, u32, u32),
) -> Result<usize, HResult> {
    let k = TAKEN.load(Ordering::Acquire);
    if k >= REFERENCED_FILES {
        missing(
            b"dwrite.dll!CreateFontFileReference(font file table full)",
            REFERENCED_FILES as u64,
        );
        return Err(crate::E_OUTOFMEMORY);
    }
    let slot = FONTS + k;
    let mut kept = [0u16; PATH_MAX];
    // SAFETY: the caller's path of `n` characters, with room for its NUL.
    for (i, c) in kept.iter_mut().take(n).enumerate() {
        *c = unsafe { *p.add(i) };
    }
    // SAFETY: a block of exactly one `Referenced`, written whole below.
    let block = unsafe { HeapAlloc(GetProcessHeap(), 0, core::mem::size_of::<Referenced>()) }
        .cast::<Referenced>();
    if block.is_null() {
        missing(b"dwrite.dll!CreateFontFileReference(out of memory)", 0);
        return Err(crate::E_OUTOFMEMORY);
    }
    cells.kind.store(kind, Ordering::Relaxed);
    cells.faces.store(faces, Ordering::Relaxed);
    cells.tag.store(tag, Ordering::Relaxed);
    // SAFETY: a fresh block of that type's size and alignment (the heap's
    // is 16), written before anything can reach it.
    unsafe {
        block.write(Referenced {
            file: Indexed { vtbl: vt(&FILE_VTBL), index: slot },
            face: Indexed { vtbl: vt(&FACE_VTBL), index: slot },
            stream: Indexed { vtbl: vt(&STREAM_VTBL), index: slot },
            key: slot as u32,
            cells,
            path_len: n,
            path: kept,
        });
    }
    REFERENCED[k].store(block, Ordering::Release);
    TAKEN.store(k + 1, Ordering::Release);
    Ok(slot)
}

/// Slot `i`'s font file object.
fn file_obj(i: usize) -> *const c_void {
    match FILE_OBJS.get(i) {
        Some(o) => (o as *const Indexed).cast(),
        None => match referenced(i) {
            Some(r) => (&raw const r.file).cast(),
            None => core::ptr::null(),
        },
    }
}

/// Slot `i`'s font face object.
fn face_obj(i: usize) -> *const c_void {
    match FACE_OBJS.get(i) {
        Some(o) => (o as *const Indexed).cast(),
        None => match referenced(i) {
            Some(r) => (&raw const r.face).cast(),
            None => core::ptr::null(),
        },
    }
}

/// Slot `i`'s file stream object.
fn stream_obj(i: usize) -> *const c_void {
    match STREAM_OBJS.get(i) {
        Some(o) => (o as *const Indexed).cast(),
        None => match referenced(i) {
            Some(r) => (&raw const r.stream).cast(),
            None => core::ptr::null(),
        },
    }
}

/// Slot `i`'s reference key (a UINT32: the slot).
fn key_obj(i: usize) -> *const c_void {
    match KEYS.get(i) {
        Some(k) => (k as *const u32).cast(),
        None => match referenced(i) {
            Some(r) => (&raw const r.key).cast(),
            None => core::ptr::null(),
        },
    }
}

/// The slot a font file object of ours stands for.
fn slot_of_file(file: *const c_void) -> Option<usize> {
    if let Some(i) =
        FILE_OBJS.iter().position(|f| core::ptr::eq((f as *const Indexed).cast(), file))
    {
        return Some(i);
    }
    (0..TAKEN.load(Ordering::Acquire))
        .find(|&k| {
            referenced(FONTS + k)
                .is_some_and(|r| core::ptr::eq((&raw const r.file).cast::<c_void>(), file))
        })
        .map(|k| FONTS + k)
}

// ---- Static objects ---------------------------------------------------

#[repr(C)]
pub struct Obj {
    vtbl: *const (),
}

/// An object of font `index`.
#[repr(C)]
pub struct Indexed {
    vtbl: *const (),
    index: usize,
}

/// One localized string (en-us).
#[repr(C)]
pub struct Strings {
    vtbl: *const (),
    text: &'static [u16],
}

// SAFETY (the three): immutable pointers to static vtables and data.
unsafe impl Sync for Obj {}
unsafe impl Sync for Indexed {}
unsafe impl Sync for Strings {}

pub(crate) fn index_of(this: *const c_void) -> usize {
    // SAFETY: `this` is one of the static Indexed objects.
    unsafe { (*this.cast::<Indexed>()).index }
}

/// Writes a static object to an output pointer.
fn give(out: *mut *const c_void, object: *const c_void) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's output.
    unsafe { *out = object };
    S_OK
}

/// The most fonts a family has.
const MOST: usize = 4;
/// A family object is one of a family as a collection has it: the system's,
/// with all its fonts (`WHOLE`), or a custom collection's, with those its
/// loader gave files of (a bit each). Each has font objects of its own, so
/// a font leads back to the family it came from.
const SUBSETS: usize = (1 << MOST) + 1;
const WHOLE: usize = 1 << MOST;
const FAMILY_OBJECTS: usize = FAMILIES * SUBSETS;
/// A custom collection has one family and that one's index; then come the
/// system's and one with none (the end-user-defined characters').
const SYSTEM: usize = FAMILY_OBJECTS;
const NONE: usize = SYSTEM + 1;
static COLLECTIONS: [Indexed; NONE + 1] = objects(vt(&COLLECTION_VTBL));
static FAMILY_OBJS: [Indexed; FAMILY_OBJECTS] = objects(vt(&FAMILY_VTBL));
/// The `k`th font of family object `s` at `s * MOST + k`.
static FONT_OBJS: [Indexed; FAMILY_OBJECTS * MOST] = objects(vt(&FONT_VTBL));

const fn objects<const N: usize>(vtbl: *const ()) -> [Indexed; N] {
    let mut out = [const { Indexed { vtbl: core::ptr::null(), index: 0 } }; N];
    let mut i = 0;
    while i < N {
        out[i] = Indexed { vtbl, index: i };
        i += 1;
    }
    out
}

/// The fonts of family object `s`, lightest first.
fn fonts_of(s: usize) -> impl Iterator<Item = usize> {
    let (family, subset) = (s / SUBSETS, s % SUBSETS);
    let first = FIRST[family];
    (first..FIRST[family + 1]).filter(move |i| subset == WHOLE || subset & 1 << (i - first) != 0)
}

/// The system's family object of `family`.
const fn whole(family: usize) -> usize {
    family * SUBSETS + WHOLE
}

/// The families the machine has the files of, in order: an image may leave
/// out the scripts' fonts.
fn families() -> impl Iterator<Item = usize> {
    (0..FAMILIES).filter(|&f| f == 0 || present(f))
}

/// Whether family `f`'s first file is there (looked for once, and no gap
/// when it is not).
fn present(f: usize) -> bool {
    static FOUND: [AtomicU8; FAMILIES] = [const { AtomicU8::new(0) }; FAMILIES];
    match FOUND[f].load(Ordering::Relaxed) {
        0 => {
            let mut p = [0u16; PATH_MAX];
            path(FIRST[f], &mut p);
            let there = open_path(p.as_ptr()).is_ok_and(|h| {
                // SAFETY: our handle.
                unsafe { CloseHandle(h) };
                true
            });
            FOUND[f].store(1 + u8::from(there), Ordering::Relaxed);
            there
        }
        n => n == 2,
    }
}

fn collection_obj(s: usize) -> *const c_void {
    (&raw const COLLECTIONS[s]).cast()
}

/// GetEudcFontCollection's: a collection of no families (measured).
pub(crate) fn no_fonts() -> *const c_void {
    collection_obj(NONE)
}

fn family_obj(s: usize) -> *const c_void {
    (&raw const FAMILY_OBJS[s]).cast()
}

fn font_obj(s: usize, i: usize) -> *const c_void {
    (&raw const FONT_OBJS[s * MOST + i - FIRST[s / SUBSETS]]).cast()
}

/// Which of gala's fonts font object number `at` is.
fn font_at(at: usize) -> usize {
    FIRST[at / MOST / SUBSETS] + at % MOST
}

/// Which of gala's fonts font object `this` is.
fn font_of(this: *const c_void) -> usize {
    font_at(index_of(this))
}
static LOADER: Obj = Obj { vtbl: vt(&LOADER_VTBL) };

static FACE_OBJS: [Indexed; FONTS] = objects(vt(&FACE_VTBL));
static FILE_OBJS: [Indexed; FONTS] = objects(vt(&FILE_VTBL));
static STREAM_OBJS: [Indexed; FONTS] = objects(vt(&STREAM_VTBL));
/// The files' reference keys: the font index (a UINT32).
static KEYS: [u32; FONTS] = {
    let mut keys = [0; FONTS];
    let mut i = 0;
    while i < FONTS {
        keys[i] = i as u32;
        i += 1;
    }
    keys
};

/// Names as the localized strings hold them: UTF-16, padded with zeros.
type Name = [u16; 24];

const FACE: usize = 0;
const FULL: usize = 1;
const PS: usize = 2;

/// The fonts' names of one kind, and their lengths.
const fn names(which: usize) -> ([Name; FONTS], [usize; FONTS]) {
    let (mut text, mut length) = ([[0; 24]; FONTS], [0; FONTS]);
    let mut i = 0;
    while i < FONTS {
        let own = &OWN_FONTS[i];
        let name = match which {
            FACE => own.face,
            FULL => own.full,
            _ => own.ps,
        };
        assert!(name.len() <= 24);
        text[i] = wide(name);
        length[i] = name.len();
        i += 1;
    }
    (text, length)
}

const fn strings<const N: usize>(text: &'static [Name; N], length: [usize; N]) -> [Strings; N] {
    let mut out = [const { Strings { vtbl: core::ptr::null(), text: &[] } }; N];
    let mut i = 0;
    while i < N {
        out[i] = Strings { vtbl: vt(&STRINGS_VTBL), text: text[i].split_at(length[i]).0 };
        i += 1;
    }
    out
}

static FAMILY_NAME_TEXT: [Name; FAMILIES] = {
    let mut text = [[0; 24]; FAMILIES];
    let mut i = 0;
    while i < FAMILIES {
        text[i] = wide(FAMILY_TEXT[i]);
        i += 1;
    }
    text
};
static FACE_NAME_TEXT: [Name; FONTS] = names(FACE).0;
static FULL_NAME_TEXT: [Name; FONTS] = names(FULL).0;
static PS_NAME_TEXT: [Name; FONTS] = names(PS).0;

static FAMILY_NAMES: [Strings; FAMILIES] = strings(&FAMILY_NAME_TEXT, {
    let mut length = [0; FAMILIES];
    let mut i = 0;
    while i < FAMILIES {
        length[i] = FAMILY_TEXT[i].len();
        i += 1;
    }
    length
});
static FACE_NAMES: [Strings; FONTS] = strings(&FACE_NAME_TEXT, names(FACE).1);
static FULL_NAMES: [Strings; FONTS] = strings(&FULL_NAME_TEXT, names(FULL).1);
static PS_NAMES: [Strings; FONTS] = strings(&PS_NAME_TEXT, names(PS).1);

/// The system collection, if gala's fonts can be read.
pub fn collection() -> Option<*const c_void> {
    data(REGULAR)?;
    Some(collection_obj(SYSTEM))
}

fn lower(c: u16) -> u16 {
    if (u16::from(b'A')..=u16::from(b'Z')).contains(&c) { c + 32 } else { c }
}

/// Method `slot` of a caller's COM object, as a function of type `F`.
///
/// # Safety
/// `this` is a COM object whose vtable has that slot with that type.
unsafe fn method<F: Copy>(this: *const c_void, slot: usize) -> F {
    // SAFETY: as the caller promises.
    unsafe {
        let vtbl = *this.cast::<*const usize>();
        core::mem::transmute_copy(&*vtbl.add(slot))
    }
}

type Release = extern "system" fn(*const c_void) -> u32;

/// The slot of the font a caller's loader serves: the system font whose
/// file holds exactly `bytes`; a system font this process may not read
/// (a sandbox's token opens no file, so its broker hands it the bytes)
/// that they say they are, which has its data from here on; else a slot
/// of the font's own, one per contents. None: out of memory.
fn slot_for_bytes(bytes: &[u8]) -> Option<usize> {
    if let Some(i) = own_named(bytes) {
        match data(i) {
            Some(own) if own == bytes => return Some(i),
            Some(_) => {}
            None => {
                supply(&OWN[i], bytes)?;
                return Some(i);
            }
        }
    }
    let (kind, faces, tag) = sniff(&bytes[..bytes.len().min(12)], bytes.len() as i64);
    let _taking = Taking::lock();
    let known = (0..TAKEN.load(Ordering::Acquire)).map(|k| FONTS + k).find(|&i| {
        referenced(i).is_some_and(|r| r.path_len == 0) && data(i).is_some_and(|d| d == bytes)
    });
    if known.is_some() {
        return known;
    }
    let (p, n) = copied(bytes)?;
    let cells = Cells::new();
    cells.data.store(p, Ordering::Relaxed);
    cells.len.store(n, Ordering::Relaxed);
    cells.state.store(2, Ordering::Relaxed);
    take_slot(core::ptr::null(), 0, cells, (kind, faces, tag)).ok()
}

/// Which of gala's own fonts `bytes` say they are, by their PostScript
/// name.
fn own_named(bytes: &[u8]) -> Option<usize> {
    let face = ttf_parser::Face::parse(bytes, 0).ok()?;
    let is = |i: usize| {
        let name = PS_NAMES[i].text;
        face.names().into_iter().any(|n| {
            n.name_id == ttf_parser::name_id::POST_SCRIPT_NAME
                && n.is_unicode()
                && n.name.len() == 2 * name.len()
                && n.name.chunks_exact(2).zip(name).all(|(b, &c)| [b[0], b[1]] == c.to_be_bytes())
        })
    };
    (0..FONTS).find(|&i| is(i))
}

/// `bytes` in a heap block of their own, never freed.
fn copied(bytes: &[u8]) -> Option<(*mut u8, usize)> {
    // SAFETY: a fresh block of that length, written whole.
    unsafe {
        let p = HeapAlloc(GetProcessHeap(), 0, bytes.len());
        if p.is_null() {
            missing(b"dwrite.dll!font from a loader (out of memory)", bytes.len() as u64);
            return None;
        }
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
        Some((p, bytes.len()))
    }
}

/// Makes a slot found unreadable (state 3) hold `bytes`.
fn supply(c: &Cells, bytes: &[u8]) -> Option<()> {
    let _taking = Taking::lock();
    if c.state.load(Ordering::Acquire) == 3 {
        let (p, n) = copied(bytes)?;
        c.data.store(p, Ordering::Release);
        c.len.store(n, Ordering::Release);
        // What `kind_of` made of it unread.
        c.kind.store(KIND_UNREAD, Ordering::Release);
        c.state.store(2, Ordering::Release);
    }
    Some(())
}

/// CreateCustomFontFileReference's file: the caller's loader's stream
/// for `key` read whole (IDWriteFontFileLoader::CreateStreamFromKey,
/// then the stream's GetFileSize and ReadFileFragment), and the file of
/// the font it is (`slot_for_bytes`).
pub fn file_from_loader(
    key: *const c_void,
    size: u32,
    loader: *const c_void,
) -> Option<*const c_void> {
    if loader.is_null() {
        return None;
    }
    // SAFETY (whole block): the caller's IDWriteFontFileLoader and the
    // stream it gives, through their documented slots.
    unsafe {
        let create: extern "system" fn(
            *const c_void,
            *const c_void,
            u32,
            *mut *const c_void,
        ) -> HResult = method(loader, 3);
        let mut stream = core::ptr::null();
        if create(loader, key, size, &mut stream) != S_OK || stream.is_null() {
            return None;
        }
        let file_size: extern "system" fn(*const c_void, *mut u64) -> HResult = method(stream, 5);
        let read: extern "system" fn(
            *const c_void,
            *mut *const u8,
            u64,
            u64,
            *mut *mut c_void,
        ) -> HResult = method(stream, 3);
        let release_fragment: extern "system" fn(*const c_void, *mut c_void) = method(stream, 4);
        let mut n = 0u64;
        let mut found = None;
        if file_size(stream, &mut n) == S_OK && n > 0 && n < 64 << 20 {
            let (mut start, mut context) = (core::ptr::null(), core::ptr::null_mut());
            if read(stream, &mut start, 0, n, &mut context) == S_OK && !start.is_null() {
                found = slot_for_bytes(core::slice::from_raw_parts(start, n as usize));
                release_fragment(stream, context);
            }
        }
        let release: Release = method(stream, 2);
        release(stream);
        let i = found?;
        Some(file_obj(i))
    }
}

/// CreateCustomFontCollection: the caller's collection loader's files for
/// `key` (CreateEnumeratorFromKey, then the enumerator's MoveNext and
/// GetCurrentFontFile). Files of the system's fonts make a collection
/// whose one family holds just them (the family most of them are of, should
/// a loader mix them); the count of other files (left out) comes back too. None: the loader failed.
pub fn custom_collection(
    factory: *const c_void,
    loader: *const c_void,
    key: *const c_void,
    size: u32,
) -> Option<(*const c_void, u32, u32)> {
    if loader.is_null() {
        return None;
    }
    let (mut ours, mut others) = ([0usize; FAMILIES], 0u32);
    // SAFETY (whole block): the caller's IDWriteFontCollectionLoader and
    // the enumerator and files it gives, through their documented slots.
    unsafe {
        let create: extern "system" fn(
            *const c_void,
            *const c_void,
            *const c_void,
            u32,
            *mut *const c_void,
        ) -> HResult = method(loader, 3);
        let mut files = core::ptr::null();
        if create(loader, factory, key, size, &mut files) != S_OK || files.is_null() {
            return None;
        }
        let move_next: extern "system" fn(*const c_void, *mut i32) -> HResult = method(files, 3);
        let current: extern "system" fn(*const c_void, *mut *const c_void) -> HResult =
            method(files, 4);
        // Bounded: a family has a handful of files.
        for _ in 0..256 {
            let mut has = 0;
            if move_next(files, &mut has) != S_OK || has == 0 {
                break;
            }
            let mut file = core::ptr::null();
            if current(files, &mut file) != S_OK || file.is_null() {
                others += 1;
                continue;
            }
            // One of the system's own fonts: a file referenced by path
            // is a font of its own and no family of this collection.
            if let Some(i) = slot_of_file(file).filter(|&i| i < FONTS) {
                let family = OWN_FONTS[i].family;
                ours[family] |= 1 << (i - FIRST[family]);
            } else {
                others += 1;
                let release: Release = method(file, 2);
                release(file);
            }
        }
        let release: Release = method(files, 2);
        release(files);
    }
    let family = (0..FAMILIES).rev().max_by_key(|&f| ours[f].count_ones()).unwrap_or(0);
    let subset = ours[family];
    others += ours.iter().map(|o| o.count_ones()).sum::<u32>() - subset.count_ones();
    Some((collection_obj(family * SUBSETS + subset), subset.count_ones(), others))
}

/// The font index of a face object of ours.
pub fn font_of_face(face: *const c_void) -> Option<usize> {
    FACE_OBJS.iter().position(|f| core::ptr::eq((f as *const Indexed).cast(), face))
}

/// The font index of a face of ours: one of gala's fonts, or of a file a
/// program referenced. None for a face of someone else's.
pub(crate) fn own_face(face: *const c_void) -> Option<usize> {
    // SAFETY: a COM object, which begins with its vtable's address.
    let ours = !face.is_null() && unsafe { *face.cast::<*const ()>() } == vt(&FACE_VTBL);
    ours.then(|| index_of(face))
}

/// The font index of a font object of ours.
pub fn index_of_font(font: *const c_void) -> Option<usize> {
    FONT_OBJS.iter().position(|f| core::ptr::eq((f as *const Indexed).cast(), font)).map(font_at)
}

/// What one of gala's fonts is as a GDI logical font: its weight,
/// whether it is italic (none is) and the name GDI
/// knows it by, which is the family's name -- a LOGFONT names a family
/// and says the rest in its own fields.
pub fn as_logfont(i: usize) -> (u32, bool, &'static [u16]) {
    (OWN_FONTS[i].weight, false, FAMILY_NAMES[OWN_FONTS[i].family].text)
}

/// Font `i`'s face object, which is a static and needs no reference.
pub(crate) fn face_object(i: usize) -> *const c_void {
    match FACE_OBJS.get(i) {
        Some(f) => (f as *const Indexed).cast(),
        None => core::ptr::null(),
    }
}

/// The face of a font file object of ours, as `CreateFontFace` asks for
/// it. Measured on Windows (`dwrite_test` step 12): the file's own face
/// type gives the face, and so do CFF (0) and UNKNOWN (6); the other
/// sfnt face type is DWRITE_E_FILEFORMAT, TYPE1, VECTOR, BITMAP and
/// anything past the enumeration are E_INVALIDARG and RAW_CFF is
/// DWRITE_E_UNSUPPORTEDOPERATION; a face index past the faces the file
/// holds is E_INVALIDARG. A file with no font gala can read in it is
/// DWRITE_E_FILEFORMAT, with the tag it begins with in the row.
pub fn face_for_file(
    file: *const c_void,
    face_type: u32,
    index: u32,
) -> Result<*const c_void, HResult> {
    let Some(i) = slot_of_file(file) else { return Err(E_INVALIDARG) };
    let (kind, faces, tag) = kind_of(i);
    let own = match kind {
        KIND_TRUETYPE => 1,
        KIND_COLLECTION => 2,
        _ => {
            missing(b"dwrite.dll!CreateFontFace(no font in the file)", u64::from(tag));
            return Err(crate::DWRITE_E_FILEFORMAT);
        }
    };
    match face_type {
        t if t == own || t == 0 || t == 6 => {}
        1 | 2 => return Err(crate::DWRITE_E_FILEFORMAT),
        7 => return Err(crate::DWRITE_E_UNSUPPORTEDOPERATION),
        _ => return Err(E_INVALIDARG),
    }
    if index >= faces {
        return Err(E_INVALIDARG);
    }
    if index > 0 {
        // Every object of a file is that file's one face, so a second
        // face of a collection has nothing to be.
        missing(b"dwrite.dll!CreateFontFace(a face past the file's first)", u64::from(index));
        return Err(crate::DWRITE_E_UNSUPPORTEDOPERATION);
    }
    if face(i).is_none() {
        // The tag said a font and the file does not parse as one: a
        // truncated or damaged file, which Windows refuses here too.
        missing(b"dwrite.dll!CreateFontFace(the font did not parse)", u64::from(tag));
        return Err(crate::DWRITE_E_FILEFORMAT);
    }
    Ok(face_obj(i))
}

// ---- IDWriteFontCollection ------------------------------------------------

static COLLECTION_VTBL: VTable<7> = VTable([
    collection_qi as *const (),
    crate::static_add_ref as *const (),
    crate::static_release as *const (),
    collection_family_count as *const (),
    collection_get_family as *const (),
    collection_find_family as *const (),
    collection_font_from_face as *const (),
]);

extern "system" fn collection_qi(
    this: *const c_void,
    riid: *const Iid,
    out: *mut *const c_void,
) -> HResult {
    query(this, b"dwrite.dll!IDWriteFontCollection::QueryInterface", &[IID_COLLECTION], riid, out)
}

/// The family objects of collection `s`, in its order.
fn families_of(s: usize) -> impl Iterator<Item = usize> {
    let own = (s < SYSTEM).then_some(s);
    own.into_iter().chain(families().filter(move |_| s == SYSTEM).map(whole))
}

extern "system" fn collection_family_count(this: *const c_void) -> u32 {
    reached!(b"IDWriteFontCollection::GetFontFamilyCount");
    families_of(index_of(this)).count() as u32
}

extern "system" fn collection_get_family(
    this: *const c_void,
    index: u32,
    out: *mut *const c_void,
) -> HResult {
    reached!(b"IDWriteFontCollection::GetFontFamily");
    match families_of(index_of(this)).nth(index as usize) {
        Some(s) => give(out, family_obj(s)),
        None => E_INVALIDARG,
    }
}

/// The family names found as Selawik: its own, and the Windows faces it
/// stands in for (gdi32 does the same).
const FAMILY_NAMES_FOUND: [&str; 12] = [
    "Selawik",
    "Segoe UI",
    "Arial",
    "Helvetica",
    "Tahoma",
    "Verdana",
    "Microsoft Sans Serif",
    "MS Shell Dlg",
    "MS Shell Dlg 2",
    "Times New Roman",
    "Calibri",
    "sans-serif",
];

/// Whether the collection answers to this family name: its own, or one
/// of the Windows families Selawik stands in for. The GDI interop object
/// asks it about the name a device context's font goes by.
pub(crate) fn family_stands_in_for(given: &[u16]) -> bool {
    FAMILY_NAMES_FOUND.iter().any(|f| same_name(f, given))
}

fn same_name(name: &str, given: &[u16]) -> bool {
    name.len() == given.len()
        && name.bytes().zip(given).all(|(a, &b)| u16::from(a.to_ascii_lowercase()) == lower(b))
}

/// The family a name is found as.
fn family_named(given: &[u16]) -> Option<usize> {
    if family_stands_in_for(given) {
        return Some(0);
    }
    if same_name("Segoe UI Emoji", given) {
        return Some(EMOJI);
    }
    (0..FAMILIES).find(|&f| same_name(FAMILY_TEXT[f], given))
}

// ---- Which font has a character (the system's fallback) --------------------

/// Whether font `i` has a glyph for `c`.
fn has(i: usize, c: char) -> bool {
    // What every text is mostly made of, without the file's tables.
    (i < FIRST[1] && matches!(c, ' '..='~')) || face(i).is_some_and(|f| f.glyph_index(c).is_some())
}

/// The font `c` is drawn in where `font` is asked for: that one if it has
/// a glyph for it, else the first family's that has, at the weight nearest.
pub(crate) fn font_with(font: usize, c: char) -> Option<usize> {
    if has(font, c) {
        return Some(font);
    }
    let weight = OWN_FONTS.get(font)?.weight;
    families().map(|f| nearest_of(whole(f), weight)).find(|&i| has(i, c))
}

/// The font `family` (a name; Selawik if there is none of it) has nearest
/// `weight`.
pub(crate) fn font_named(family: &[u16], weight: u32) -> usize {
    let f = family_named(family).filter(|&f| f == 0 || present(f)).unwrap_or(0);
    nearest_of(whole(f), weight)
}

/// Font `i`'s object, as the system collection has it.
pub(crate) fn system_font(i: usize) -> *const c_void {
    font_obj(whole(OWN_FONTS[i].family), i)
}

/// The face of the family's font nearest `weight`, which is how a font
/// named by weight alone -- a LOGFONT's, a device context's -- becomes a
/// face.
pub(crate) fn face_for_weight(weight: u32, out: *mut *const c_void) -> HResult {
    give(out, face_object(nearest(weight)))
}

extern "system" fn collection_find_family(
    this: *const c_void,
    name: *const u16,
    index: *mut u32,
    exists: *mut i32,
) -> HResult {
    reached!(b"IDWriteFontCollection::FindFamilyName");
    if name.is_null() || index.is_null() || exists.is_null() {
        return E_INVALIDARG;
    }
    let mut n = 0;
    // SAFETY: the caller's NUL-terminated name.
    while unsafe { *name.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: as above.
    let named = family_named(unsafe { core::slice::from_raw_parts(name, n) });
    let at = named.and_then(|f| families_of(index_of(this)).position(|s| s / SUBSETS == f));
    // SAFETY: the caller's outputs.
    unsafe {
        *index = at.map_or(u32::MAX, |at| at as u32);
        *exists = i32::from(at.is_some());
    }
    S_OK
}

extern "system" fn collection_font_from_face(
    this: *const c_void,
    face: *const c_void,
    out: *mut *const c_void,
) -> HResult {
    reached!(b"IDWriteFontCollection::GetFontFromFontFace");
    match FACE_OBJS.iter().position(|f| core::ptr::eq((f as *const Indexed).cast(), face)) {
        Some(i) => match families_of(index_of(this)).find(|&s| fonts_of(s).any(|f| f == i)) {
            Some(s) => give(out, font_obj(s, i)),
            None => DWRITE_E_NOFONT,
        },
        None => DWRITE_E_NOFONT,
    }
}

// ---- IDWriteFontFamily (and IDWriteFontList) --------------------------

static FAMILY_VTBL: VTable<9> = VTable([
    family_qi as *const (),
    crate::static_add_ref as *const (),
    crate::static_release as *const (),
    family_collection as *const (),
    family_font_count as *const (),
    family_get_font as *const (),
    family_names as *const (),
    family_first_matching as *const (),
    family_matching as *const (),
]);

extern "system" fn family_qi(
    this: *const c_void,
    riid: *const Iid,
    out: *mut *const c_void,
) -> HResult {
    query(
        this,
        b"dwrite.dll!IDWriteFontFamily::QueryInterface",
        &[IID_FAMILY, IID_FONT_LIST],
        riid,
        out,
    )
}

extern "system" fn family_collection(this: *const c_void, out: *mut *const c_void) -> HResult {
    reached!(b"IDWriteFontFamily::GetFontCollection");
    let s = index_of(this);
    give(out, collection_obj(if s % SUBSETS == WHOLE { SYSTEM } else { s }))
}

extern "system" fn family_font_count(this: *const c_void) -> u32 {
    reached!(b"IDWriteFontFamily::GetFontCount");
    fonts_of(index_of(this)).count() as u32
}

extern "system" fn family_get_font(
    this: *const c_void,
    index: u32,
    out: *mut *const c_void,
) -> HResult {
    reached!(b"IDWriteFontFamily::GetFont");
    match fonts_of(index_of(this)).nth(index as usize) {
        Some(i) => give(out, font_obj(index_of(this), i)),
        None => E_INVALIDARG,
    }
}

extern "system" fn family_names(this: *const c_void, out: *mut *const c_void) -> HResult {
    reached!(b"IDWriteFontFamily::GetFamilyNames");
    give(out, (&raw const FAMILY_NAMES[index_of(this) / SUBSETS]).cast())
}

/// Selawik's font nearest weight `weight`.
pub(crate) fn nearest(weight: u32) -> usize {
    nearest_of(whole(0), weight)
}

/// The same among the fonts of family object `s`.
fn nearest_of(s: usize, weight: u32) -> usize {
    fonts_of(s).min_by_key(|&i| OWN_FONTS[i].weight.abs_diff(weight)).unwrap_or(REGULAR)
}

extern "system" fn family_first_matching(
    this: *const c_void,
    weight: u32,
    _stretch: u32,
    _style: u32,
    out: *mut *const c_void,
) -> HResult {
    reached!(b"IDWriteFontFamily::GetFirstMatchingFont");
    let s = index_of(this);
    give(out, font_obj(s, nearest_of(s, weight)))
}

/// GetMatchingFonts: the family's fonts as a font list (in the family's
/// order, not sorted by closeness to the request).
extern "system" fn family_matching(
    this: *const c_void,
    _weight: u32,
    _stretch: u32,
    _style: u32,
    out: *mut *const c_void,
) -> HResult {
    reached!(b"IDWriteFontFamily::GetMatchingFonts");
    give(out, this)
}

// ---- IDWriteFont ----------------------------------------------------------

static FONT_VTBL: VTable<14> = VTable([
    font_qi as *const (),
    crate::static_add_ref as *const (),
    crate::static_release as *const (),
    font_family as *const (),
    font_weight as *const (),
    font_stretch as *const (),
    font_style as *const (),
    font_is_symbol as *const (),
    font_face_names as *const (),
    font_informational as *const (),
    font_simulations as *const (),
    font_metrics as *const (),
    font_has_character as *const (),
    font_create_face as *const (),
]);

extern "system" fn font_qi(
    this: *const c_void,
    riid: *const Iid,
    out: *mut *const c_void,
) -> HResult {
    query(this, b"dwrite.dll!IDWriteFont::QueryInterface", &[IID_FONT], riid, out)
}

extern "system" fn font_family(this: *const c_void, out: *mut *const c_void) -> HResult {
    reached!(b"IDWriteFont::GetFontFamily");
    give(out, family_obj(index_of(this) / MOST))
}

extern "system" fn font_weight(this: *const c_void) -> u32 {
    OWN_FONTS[font_of(this)].weight
}

/// DWRITE_FONT_STRETCH_NORMAL.
extern "system" fn font_stretch(_this: *const c_void) -> u32 {
    5
}

/// DWRITE_FONT_STYLE_NORMAL.
extern "system" fn font_style(_this: *const c_void) -> u32 {
    0
}

extern "system" fn font_is_symbol(_this: *const c_void) -> i32 {
    0
}

extern "system" fn font_face_names(this: *const c_void, out: *mut *const c_void) -> HResult {
    reached!(b"IDWriteFont::GetFaceNames");
    give(out, (&raw const FACE_NAMES[font_of(this)]).cast())
}

/// GetInformationalStrings: the Win32 family and subfamily names, the full
/// name and the PostScript name; other strings do not exist.
extern "system" fn font_informational(
    this: *const c_void,
    id: u32,
    out: *mut *const c_void,
    exists: *mut i32,
) -> HResult {
    reached!(b"IDWriteFont::GetInformationalStrings");
    if out.is_null() || exists.is_null() {
        return E_INVALIDARG;
    }
    let i = font_of(this);
    let strings: Option<*const Strings> = match id {
        11 | 13 => Some(&raw const FAMILY_NAMES[OWN_FONTS[i].family]), // WIN32_FAMILY_NAMES, PREFERRED_FAMILY_NAMES
        12 | 14 => Some(&raw const FACE_NAMES[i]),
        16 => Some(&raw const FULL_NAMES[i]),
        17 => Some(&raw const PS_NAMES[i]),
        _ => None,
    };
    // SAFETY: the caller's outputs.
    unsafe {
        *exists = i32::from(strings.is_some());
        *out = strings.map_or(core::ptr::null(), |s| s.cast());
    }
    S_OK
}

extern "system" fn font_simulations(_this: *const c_void) -> u32 {
    0
}

extern "system" fn font_metrics(this: *const c_void, out: *mut [u8; 20]) {
    reached!(b"IDWriteFont::GetMetrics");
    if !out.is_null() {
        // SAFETY: the caller's DWRITE_FONT_METRICS.
        unsafe { *out = metrics(font_of(this)) };
    }
}

extern "system" fn font_has_character(
    this: *const c_void,
    value: u32,
    exists: *mut i32,
) -> HResult {
    reached!(b"IDWriteFont::HasCharacter");
    if exists.is_null() {
        return E_INVALIDARG;
    }
    let has = char::from_u32(value)
        .and_then(|c| face(font_of(this))?.glyph_index(c))
        .is_some_and(|g| g.0 != 0);
    // SAFETY: the caller's output.
    unsafe { *exists = i32::from(has) };
    S_OK
}

extern "system" fn font_create_face(this: *const c_void, out: *mut *const c_void) -> HResult {
    reached!(b"IDWriteFont::CreateFontFace");
    let i = font_of(this);
    if data(i).is_none() {
        return crate::DWRITE_E_FILENOTFOUND;
    }
    give(out, (&raw const FACE_OBJS[i]).cast())
}

/// The four numbers a line of text is built from, in design units: the
/// em, the ascent and descent and the line gap. OS/2 has them: its
/// typographic ones when the font says to use those (USE_TYPO_METRICS:
/// Noto's and the emoji's do), else Windows' ascent and descent with
/// hhea's gap; without that table they are the face's own. Taking
/// the parsed face rather than an index so that a caller which already
/// has one does not parse it twice; `layout` measures with these.
pub(crate) fn design(f: &ttf_parser::Face<'_>) -> (i32, i32, i32, i32) {
    let (ascent, descent, gap) = match f.tables().os2 {
        Some(os2) if os2.use_typographic_metrics() => (
            os2.typographic_ascender(),
            os2.typographic_descender().saturating_abs(),
            os2.typographic_line_gap(),
        ),
        Some(os2) => {
            (os2.windows_ascender(), os2.windows_descender().saturating_abs(), f.line_gap())
        }
        None => (f.ascender(), f.descender().saturating_abs(), f.line_gap()),
    };
    (i32::from(f.units_per_em()), i32::from(ascent), i32::from(descent), i32::from(gap))
}

/// DWRITE_FONT_METRICS of font `i` (design units): the Windows ascent and
/// descent (OS/2), the line gap (hhea), cap and x heights, underline
/// (post) and strikethrough (OS/2).
pub(crate) fn metrics(i: usize) -> [u8; 20] {
    let mut m = [0u8; 20];
    let Some(f) = face(i) else { return m };
    let (upem, ascent, descent, line_gap) = design(&f);
    let (ascent, descent) = (ascent as i16, descent as i16);
    let under = f.underline_metrics();
    let strike = f.strikeout_metrics();
    let fields: [i16; 10] = [
        upem as i16,
        ascent,
        descent,
        line_gap as i16,
        // A font that leaves them out (0) is taken to have usual ones.
        f.capital_height().filter(|&h| h != 0).unwrap_or((upem * 7 / 10) as i16),
        f.x_height().filter(|&h| h != 0).unwrap_or((upem / 2) as i16),
        under.map_or(-(ascent / 10), |u| u.position),
        under.map_or(ascent / 20, |u| u.thickness),
        strike.map_or(ascent / 3, |s| s.position),
        strike.map_or(ascent / 20, |s| s.thickness),
    ];
    for (k, v) in fields.iter().enumerate() {
        m[2 * k..2 * k + 2].copy_from_slice(&v.to_le_bytes());
    }
    m
}

// ---- IDWriteLocalizedStrings ---------------------------------------------

static STRINGS_VTBL: VTable<9> = VTable([
    strings_qi as *const (),
    crate::static_add_ref as *const (),
    crate::static_release as *const (),
    strings_count as *const (),
    strings_find_locale as *const (),
    strings_locale_length as *const (),
    strings_locale as *const (),
    strings_length as *const (),
    strings_get as *const (),
]);

static LOCALE: [u16; 5] = wide("en-us");

extern "system" fn strings_qi(
    this: *const c_void,
    riid: *const Iid,
    out: *mut *const c_void,
) -> HResult {
    query(this, b"dwrite.dll!IDWriteLocalizedStrings::QueryInterface", &[IID_STRINGS], riid, out)
}

extern "system" fn strings_count(_this: *const c_void) -> u32 {
    reached!(b"IDWriteLocalizedStrings::GetCount");
    1
}

extern "system" fn strings_find_locale(
    _this: *const c_void,
    name: *const u16,
    index: *mut u32,
    exists: *mut i32,
) -> HResult {
    reached!(b"IDWriteLocalizedStrings::FindLocaleName");
    if name.is_null() || index.is_null() || exists.is_null() {
        return E_INVALIDARG;
    }
    let mut same = true;
    for (k, &c) in LOCALE.iter().enumerate() {
        // SAFETY: the caller's NUL-terminated name (stops at a mismatch).
        let given = unsafe { *name.add(k) };
        if lower(given) != c {
            same = false;
            break;
        }
    }
    // SAFETY: as above, then the caller's outputs.
    unsafe {
        same = same && *name.add(LOCALE.len()) == 0;
        *index = if same { 0 } else { u32::MAX };
        *exists = i32::from(same);
    }
    S_OK
}

fn copy_string(text: &[u16], buf: *mut u16, size: u32) -> HResult {
    if buf.is_null() {
        return E_INVALIDARG;
    }
    if (size as usize) < text.len() + 1 {
        if size > 0 {
            // SAFETY: the caller's buffer of at least one character.
            unsafe { *buf = 0 };
        }
        return E_NOT_SUFFICIENT_BUFFER;
    }
    // SAFETY: the caller's buffer of `size` characters.
    unsafe {
        core::ptr::copy_nonoverlapping(text.as_ptr(), buf, text.len());
        *buf.add(text.len()) = 0;
    }
    S_OK
}

extern "system" fn strings_locale_length(
    _this: *const c_void,
    index: u32,
    len: *mut u32,
) -> HResult {
    if index != 0 || len.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's output.
    unsafe { *len = LOCALE.len() as u32 };
    S_OK
}

extern "system" fn strings_locale(
    _this: *const c_void,
    index: u32,
    buf: *mut u16,
    size: u32,
) -> HResult {
    if index != 0 {
        return E_INVALIDARG;
    }
    copy_string(&LOCALE, buf, size)
}

fn text_of(this: *const c_void) -> &'static [u16] {
    // SAFETY: `this` is one of the static Strings objects.
    unsafe { (*this.cast::<Strings>()).text }
}

extern "system" fn strings_length(this: *const c_void, index: u32, len: *mut u32) -> HResult {
    reached!(b"IDWriteLocalizedStrings::GetStringLength");
    if index != 0 || len.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's output.
    unsafe { *len = text_of(this).len() as u32 };
    S_OK
}

extern "system" fn strings_get(
    this: *const c_void,
    index: u32,
    buf: *mut u16,
    size: u32,
) -> HResult {
    reached!(b"IDWriteLocalizedStrings::GetString");
    if index != 0 {
        return E_INVALIDARG;
    }
    copy_string(text_of(this), buf, size)
}

// ---- IDWriteFontFace ------------------------------------------------------

static FACE_VTBL: VTable<35> = VTable([
    face_qi as *const (),
    crate::static_add_ref as *const (),
    crate::static_release as *const (),
    face_type as *const (),
    face_files as *const (),
    face_index as *const (),
    font_simulations as *const (),
    font_is_symbol as *const (),
    face_metrics as *const (),
    face_glyph_count as *const (),
    face_design_glyph_metrics as *const (),
    face_glyph_indices as *const (),
    face_try_get_table as *const (),
    face_release_table as *const (),
    face_glyph_run_outline as *const (),
    face_recommended_rendering_mode as *const (),
    face_gdi_metrics as *const (),
    face_gdi_glyph_metrics as *const (),
    crate::color::face1_GetMetrics as *const (),
    crate::color::face1_GetGdiCompatibleMetrics as *const (),
    crate::color::face1_GetCaretMetrics as *const (),
    crate::color::face1_GetUnicodeRanges as *const (),
    crate::color::face1_IsMonospacedFont as *const (),
    crate::color::face1_GetDesignGlyphAdvances as *const (),
    crate::color::face1_GetGdiCompatibleGlyphAdvances as *const (),
    crate::color::face1_GetKerningPairAdjustments as *const (),
    crate::color::face1_HasKerningPairs as *const (),
    crate::color::face1_GetRecommendedRenderingMode as *const (),
    crate::color::face1_GetVerticalGlyphVariants as *const (),
    crate::color::face1_HasVerticalGlyphVariants as *const (),
    crate::color::face2_IsColorFont as *const (),
    crate::color::face2_GetColorPaletteCount as *const (),
    crate::color::face2_GetPaletteEntryCount as *const (),
    crate::color::face2_GetPaletteEntries as *const (),
    crate::color::face2_GetRecommendedRenderingMode as *const (),
]);

extern "system" fn face_qi(
    this: *const c_void,
    riid: *const Iid,
    out: *mut *const c_void,
) -> HResult {
    const IIDS: [Iid; 3] = [IID_FACE, IID_FACE1, IID_FACE2];
    query(this, b"dwrite.dll!IDWriteFontFace::QueryInterface", &IIDS, riid, out)
}

/// The face type of the file this face is of: TrueType, or
/// DWRITE_FONT_FACE_TYPE_OPENTYPE_COLLECTION for a collection.
extern "system" fn face_type(this: *const c_void) -> u32 {
    reached!(b"IDWriteFontFace::GetType");
    match kind_of(index_of(this)).0 {
        KIND_COLLECTION => 2,
        _ => 1,
    }
}

extern "system" fn face_files(
    this: *const c_void,
    count: *mut u32,
    files: *mut *const c_void,
) -> HResult {
    reached!(b"IDWriteFontFace::GetFiles");
    if count.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's count and (when given) array of *count files.
    unsafe {
        if !files.is_null() {
            if *count < 1 {
                return E_INVALIDARG;
            }
            *files = file_obj(index_of(this));
        }
        *count = 1;
    }
    S_OK
}

extern "system" fn face_index(_this: *const c_void) -> u32 {
    0
}

extern "system" fn face_glyph_count(this: *const c_void) -> u16 {
    reached!(b"IDWriteFontFace::GetGlyphCount");
    face(index_of(this)).map_or(0, |f| f.number_of_glyphs())
}

/// DWRITE_GLYPH_METRICS (design units) of `glyph`.
fn glyph_metrics(f: &ttf_parser::Face<'_>, ascent: i32, descent: i32, glyph: u16) -> [i32; 7] {
    let g = ttf_parser::GlyphId(glyph);
    let advance = i32::from(f.glyph_hor_advance(g).unwrap_or(0));
    let height = ascent + descent;
    match f.glyph_bounding_box(g) {
        Some(b) => {
            let lsb = i32::from(f.glyph_hor_side_bearing(g).unwrap_or(b.x_min));
            let rsb = advance - lsb - (i32::from(b.x_max) - i32::from(b.x_min));
            let tsb = ascent - i32::from(b.y_max);
            let bsb = height - tsb - (i32::from(b.y_max) - i32::from(b.y_min));
            [lsb, advance, rsb, tsb, height, bsb, ascent]
        }
        // An empty glyph (a space): all advance, no ink.
        None => [0, advance, advance, 0, height, height, ascent],
    }
}

extern "system" fn face_design_glyph_metrics(
    this: *const c_void,
    glyphs: *const u16,
    count: u32,
    out: *mut [i32; 7],
    _sideways: i32,
) -> HResult {
    reached!(b"IDWriteFontFace::GetDesignGlyphMetrics");
    if (glyphs.is_null() || out.is_null()) && count != 0 {
        return E_INVALIDARG;
    }
    let Some(f) = face(index_of(this)) else { return crate::E_FAIL };
    let m = metrics(index_of(this));
    let ascent = i32::from(i16::from_le_bytes([m[2], m[3]]));
    let descent = i32::from(i16::from_le_bytes([m[4], m[5]]));
    for k in 0..count as usize {
        // SAFETY: the caller's arrays of `count` entries.
        unsafe { *out.add(k) = glyph_metrics(&f, ascent, descent, *glyphs.add(k)) };
    }
    S_OK
}

extern "system" fn face_glyph_indices(
    this: *const c_void,
    codepoints: *const u32,
    count: u32,
    out: *mut u16,
) -> HResult {
    reached!(b"IDWriteFontFace::GetGlyphIndices");
    if (codepoints.is_null() || out.is_null()) && count != 0 {
        return E_INVALIDARG;
    }
    let f = face(index_of(this));
    for k in 0..count as usize {
        // SAFETY: the caller's arrays of `count` entries.
        unsafe {
            let c = char::from_u32(*codepoints.add(k));
            *out.add(k) = c.and_then(|c| f.as_ref()?.glyph_index(c)).map_or(0, |g| g.0);
        }
    }
    S_OK
}

extern "system" fn face_try_get_table(
    this: *const c_void,
    tag: u32,
    table: *mut *const u8,
    size: *mut u32,
    context: *mut *mut c_void,
    exists: *mut i32,
) -> HResult {
    reached!(b"IDWriteFontFace::TryGetFontTable");
    if table.is_null() || size.is_null() || context.is_null() || exists.is_null() {
        return E_INVALIDARG;
    }
    // DWRITE_MAKE_OPENTYPE_TAG puts the first character in the low byte.
    let found = data(index_of(this))
        .and_then(|d| ttf_parser::RawFace::parse(d, 0).ok())
        .and_then(|raw| raw.table(ttf_parser::Tag::from_bytes(&tag.to_le_bytes())));
    // SAFETY: the caller's outputs; the table lies in the static font data.
    unsafe {
        *context = core::ptr::null_mut();
        match found {
            Some(t) => {
                *table = t.as_ptr();
                *size = t.len() as u32;
                *exists = 1;
            }
            None => {
                *table = core::ptr::null();
                *size = 0;
                *exists = 0;
            }
        }
    }
    S_OK
}

extern "system" fn face_release_table(_this: *const c_void, _context: *mut c_void) {}

#[allow(clippy::too_many_arguments)]
extern "system" fn face_glyph_run_outline(
    this: *const c_void,
    em: f32,
    glyphs: *const u16,
    advances: *const f32,
    offsets: *const [f32; 2],
    count: u32,
    sideways: i32,
    rtl: i32,
    sink: *const c_void,
) -> HResult {
    reached!(b"IDWriteFontFace::GetGlyphRunOutline");
    crate::glyphs::outline(
        index_of(this),
        em,
        glyphs,
        advances,
        offsets,
        count,
        sideways != 0,
        rtl != 0,
        sink,
    )
}

/// DWRITE_RENDERING_MODE_NATURAL_SYMMETRIC (anti-aliased, as gala draws).
extern "system" fn face_recommended_rendering_mode(
    _this: *const c_void,
    _em: f32,
    _pixels_per_dip: f32,
    _measuring: u32,
    _params: *const c_void,
    mode: *mut u32,
) -> HResult {
    reached!(b"IDWriteFontFace::GetRecommendedRenderingMode");
    if mode.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's output.
    unsafe { *mode = 5 };
    S_OK
}

extern "system" fn face_metrics(this: *const c_void, out: *mut [u8; 20]) {
    reached!(b"IDWriteFontFace::GetMetrics");
    if !out.is_null() {
        // SAFETY: the caller's DWRITE_FONT_METRICS.
        unsafe { *out = metrics(index_of(this)) };
    }
}

/// GetGdiCompatibleMetrics: the design metrics (gala does not hint).
extern "system" fn face_gdi_metrics(
    this: *const c_void,
    _em: f32,
    _pixels_per_dip: f32,
    _transform: *const c_void,
    out: *mut [u8; 20],
) -> HResult {
    reached!(b"IDWriteFontFace::GetGdiCompatibleMetrics");
    if out.is_null() {
        return E_INVALIDARG;
    }
    face_metrics(this, out);
    S_OK
}

/// GetGdiCompatibleGlyphMetrics: the design metrics (gala does not hint).
#[allow(clippy::too_many_arguments)]
extern "system" fn face_gdi_glyph_metrics(
    this: *const c_void,
    _em: f32,
    _pixels_per_dip: f32,
    _transform: *const c_void,
    _natural: i32,
    glyphs: *const u16,
    count: u32,
    out: *mut [i32; 7],
    sideways: i32,
) -> HResult {
    reached!(b"IDWriteFontFace::GetGdiCompatibleGlyphMetrics");
    face_design_glyph_metrics(this, glyphs, count, out, sideways)
}

// ---- IDWriteFontFile, the local loader, streams ---------------------------

static FILE_VTBL: VTable<6> = VTable([
    file_qi as *const (),
    crate::static_add_ref as *const (),
    crate::static_release as *const (),
    file_reference_key as *const (),
    file_loader as *const (),
    file_analyze as *const (),
]);

extern "system" fn file_qi(
    this: *const c_void,
    riid: *const Iid,
    out: *mut *const c_void,
) -> HResult {
    query(this, b"dwrite.dll!IDWriteFontFile::QueryInterface", &[IID_FILE], riid, out)
}

extern "system" fn file_reference_key(
    this: *const c_void,
    key: *mut *const c_void,
    size: *mut u32,
) -> HResult {
    reached!(b"IDWriteFontFile::GetReferenceKey");
    if key.is_null() || size.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's outputs.
    unsafe {
        *key = key_obj(index_of(this));
        *size = 4;
    }
    S_OK
}

extern "system" fn file_loader(_this: *const c_void, out: *mut *const c_void) -> HResult {
    reached!(b"IDWriteFontFile::GetLoader");
    give(out, (&raw const LOADER).cast())
}

/// Analyze: what the file holds, which its contents decide and its name
/// does not -- a TrueType font (DWRITE_FONT_FILE_TYPE_TRUETYPE, one
/// TrueType face), an OpenType/TrueType collection (its header's face
/// count), or no font gala can read: then S_OK all the same, with
/// isSupportedFontFile FALSE, the unknown file and face types and no
/// faces, as Windows answers for a file that is no font. An empty file
/// is HRESULT_FROM_WIN32(ERROR_FILE_INVALID), Windows' answer too. All
/// measured (`dwrite_test` step 12).
///
/// The unsupported answer is written before the branch: Windows writes
/// it even for the call it fails, and a refusal that leaves the
/// caller's outputs untouched tells it nothing at all.
extern "system" fn file_analyze(
    this: *const c_void,
    supported: *mut i32,
    file_type: *mut u32,
    face_type: *mut u32,
    faces: *mut u32,
) -> HResult {
    reached!(b"IDWriteFontFile::Analyze");
    if supported.is_null() || file_type.is_null() || faces.is_null() {
        return E_INVALIDARG;
    }
    let (kind, count, tag) = kind_of(index_of(this));
    // SAFETY (both blocks): the caller's outputs (the face type is
    // optional, as Analyze documents it).
    unsafe {
        *supported = 0;
        *file_type = 0;
        if !face_type.is_null() {
            *face_type = 6;
        }
        *faces = 0;
    }
    let (file_kind, face_kind) = match kind {
        KIND_TRUETYPE => (2, 1),
        KIND_COLLECTION => (3, 2),
        KIND_EMPTY => {
            missing(b"dwrite.dll!IDWriteFontFile::Analyze(nothing in the file)", 0);
            return crate::E_FILE_INVALID;
        }
        _ => {
            // The tag says what the program handed DirectWrite instead
            // (`OTTO`, a CFF font gala does not read yet, among them).
            missing(b"dwrite.dll!IDWriteFontFile::Analyze(no font in the file)", u64::from(tag));
            return S_OK;
        }
    };
    unsafe {
        *supported = 1;
        *file_type = file_kind;
        if !face_type.is_null() {
            *face_type = face_kind;
        }
        *faces = count.max(1);
    }
    S_OK
}

static LOADER_VTBL: VTable<7> = VTable([
    loader_qi as *const (),
    crate::static_add_ref as *const (),
    crate::static_release as *const (),
    loader_create_stream as *const (),
    loader_path_length as *const (),
    loader_path as *const (),
    loader_write_time as *const (),
]);

extern "system" fn loader_qi(
    this: *const c_void,
    riid: *const Iid,
    out: *mut *const c_void,
) -> HResult {
    query(
        this,
        b"dwrite.dll!IDWriteFontFileLoader::QueryInterface",
        &[IID_FILE_LOADER, IID_LOCAL_LOADER],
        riid,
        out,
    )
}

/// The slot a reference key names (our keys are a UINT32 slot: one of
/// gala's own fonts, or a file referenced by path).
fn key_index(key: *const c_void, size: u32) -> Option<usize> {
    if key.is_null() || size != 4 {
        return None;
    }
    // SAFETY: a 4-byte key.
    let i = unsafe { key.cast::<u32>().read_unaligned() } as usize;
    (i < FONTS || referenced(i).is_some()).then_some(i)
}

extern "system" fn loader_create_stream(
    _this: *const c_void,
    key: *const c_void,
    size: u32,
    out: *mut *const c_void,
) -> HResult {
    reached!(b"IDWriteLocalFontFileLoader::CreateStreamFromKey");
    let Some(i) = key_index(key, size) else { return E_INVALIDARG };
    if data(i).is_none() {
        return crate::DWRITE_E_FILENOTFOUND;
    }
    give(out, stream_obj(i))
}

extern "system" fn loader_path_length(
    _this: *const c_void,
    key: *const c_void,
    size: u32,
    len: *mut u32,
) -> HResult {
    reached!(b"IDWriteLocalFontFileLoader::GetFilePathLengthFromKey");
    let Some(i) = key_index(key, size) else { return E_INVALIDARG };
    if len.is_null() {
        return E_INVALIDARG;
    }
    let mut p = [0u16; PATH_MAX];
    // SAFETY: the caller's output.
    unsafe { *len = path(i, &mut p) as u32 };
    S_OK
}

extern "system" fn loader_path(
    _this: *const c_void,
    key: *const c_void,
    size: u32,
    buf: *mut u16,
    len: u32,
) -> HResult {
    reached!(b"IDWriteLocalFontFileLoader::GetFilePathFromKey");
    let Some(i) = key_index(key, size) else { return E_INVALIDARG };
    let mut p = [0u16; PATH_MAX];
    let n = path(i, &mut p);
    copy_string(&p[..n], buf, len)
}

extern "system" fn loader_write_time(
    _this: *const c_void,
    key: *const c_void,
    size: u32,
    time: *mut u64,
) -> HResult {
    reached!(b"IDWriteLocalFontFileLoader::GetLastWriteTimeFromKey");
    if key_index(key, size).is_none() || time.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's FILETIME (gala's font files never change).
    unsafe { time.write_unaligned(0) };
    S_OK
}

static STREAM_VTBL: VTable<7> = VTable([
    stream_qi as *const (),
    crate::static_add_ref as *const (),
    crate::static_release as *const (),
    stream_read as *const (),
    stream_release_fragment as *const (),
    stream_size as *const (),
    stream_write_time as *const (),
]);

extern "system" fn stream_qi(
    this: *const c_void,
    riid: *const Iid,
    out: *mut *const c_void,
) -> HResult {
    query(this, b"dwrite.dll!IDWriteFontFileStream::QueryInterface", &[IID_STREAM], riid, out)
}

/// ReadFileFragment: a pointer into the file's data (it stays valid: the
/// data is never freed).
extern "system" fn stream_read(
    this: *const c_void,
    start: *mut *const u8,
    offset: u64,
    size: u64,
    context: *mut *mut c_void,
) -> HResult {
    reached!(b"IDWriteFontFileStream::ReadFileFragment");
    if start.is_null() || context.is_null() {
        return E_INVALIDARG;
    }
    let Some(d) = data(index_of(this)) else { return crate::E_FAIL };
    let fits = offset.checked_add(size).is_some_and(|end| end <= d.len() as u64);
    // SAFETY: the caller's outputs; the fragment lies in the data.
    unsafe {
        *context = core::ptr::null_mut();
        if !fits {
            *start = core::ptr::null();
            return crate::E_FAIL;
        }
        *start = d.as_ptr().add(offset as usize);
    }
    S_OK
}

extern "system" fn stream_release_fragment(_this: *const c_void, _context: *mut c_void) {}

extern "system" fn stream_size(this: *const c_void, size: *mut u64) -> HResult {
    reached!(b"IDWriteFontFileStream::GetFileSize");
    if size.is_null() {
        return E_INVALIDARG;
    }
    let Some(d) = data(index_of(this)) else { return crate::E_FAIL };
    // SAFETY: the caller's output.
    unsafe { *size = d.len() as u64 };
    S_OK
}

extern "system" fn stream_write_time(_this: *const c_void, time: *mut u64) -> HResult {
    reached!(b"IDWriteFontFileStream::GetLastWriteTime");
    if time.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's output.
    unsafe { *time = 0 };
    S_OK
}

#[allow(dead_code)]
const _: () = assert!(E_NOTIMPL != S_OK);
