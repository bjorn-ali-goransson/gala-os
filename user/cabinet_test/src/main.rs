//! cabinet.dll's FDI functions (fdi.h), with which installers unpack the
//! cabinets they carry: Chromium's mini_installer.exe takes its setup.exe
//! out of one so (ROADMAP BR).
//!
//! Every expected value is Windows' own answer (build 26300, this program
//! run there): the notifications in their order with their fields, the
//! error block after a failure, the name handed to the open callback. The
//! cabinets are makecab's (`data/make.py`): `mszip.cab` and `lzx.cab` hold
//! `one.txt`, `sub\two.bin` (70000 bytes: three blocks whose window
//! carries over), the empty `three.txt` and, in a folder of its own,
//! `four.txt`; `reserve.cab` has bytes set aside in its header, folders
//! and blocks. The damaged ones are those with a byte changed.
//!
//! The program keeps the files itself: the callbacks serve the cabinet
//! from memory and compare what is written with what belongs there.
//!
//! The same source builds `wow64_cabinet_test`, the 32-bit (x86) program.
//! Prints `cabinet_test: ok` (`wow64_cabinet_test: ok`), or
//! `<name>: <case>: ...` with what came and what was expected, and exits
//! with 1.

#![no_std]
#![no_main]

use core::cell::UnsafeCell;
use core::ffi::c_void;

use ntrt as _;

#[cfg(not(target_arch = "x86"))]
const NAME: &str = "cabinet_test";
#[cfg(target_arch = "x86")]
const NAME: &str = "wow64_cabinet_test";

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> usize;
    fn WriteFile(h: usize, buf: *const u8, len: u32, written: *mut u32, overlapped: usize) -> i32;
    fn GetProcessHeap() -> usize;
    fn HeapAlloc(heap: usize, flags: u32, size: usize) -> *mut c_void;
    fn HeapFree(heap: usize, flags: u32, p: *mut c_void) -> i32;
    fn ExitProcess(code: u32) -> !;
}

// The compiler makes calls of it out of loops that look for a NUL.
#[cfg(not(target_arch = "x86"))]
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn strlen(s: *const u8) -> usize;
}

type Alloc = extern "C" fn(u32) -> *mut c_void;
type Free = extern "C" fn(*mut c_void);
type Open = extern "C" fn(*const u8, i32, i32) -> isize;
type Read = extern "C" fn(isize, *mut u8, u32) -> u32;
type Write = extern "C" fn(isize, *const u8, u32) -> u32;
type Close = extern "C" fn(isize) -> i32;
type Seek = extern "C" fn(isize, i32, i32) -> i32;
type Notify = extern "C" fn(i32, *mut Notification) -> isize;

#[cfg_attr(
    target_arch = "x86",
    link(name = "cabinet", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "cabinet", kind = "raw-dylib"))]
unsafe extern "C" {
    fn FDICreate(
        alloc: Option<Alloc>,
        free: Option<Free>,
        open: Option<Open>,
        read: Option<Read>,
        write: Option<Write>,
        close: Option<Close>,
        seek: Option<Seek>,
        cpu: i32,
        erf: *mut Erf,
    ) -> *mut c_void;
    fn FDIIsCabinet(fdi: *mut c_void, file: isize, info: *mut Info) -> i32;
    fn FDICopy(
        fdi: *mut c_void,
        cabinet: *const u8,
        path: *const u8,
        flags: i32,
        notify: Option<Notify>,
        decrypt: usize,
        user: *mut c_void,
    ) -> i32;
    fn FDIDestroy(fdi: *mut c_void) -> i32;
}

/// ERF.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Erf {
    oper: i32,
    kind: i32,
    error: i32,
}

/// FDICABINETINFO.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Info {
    size: i32,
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
struct Notification {
    cb: i32,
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

const CABINET_INFO: i32 = 0;
const COPY_FILE: i32 = 2;
const CLOSE_FILE_INFO: i32 = 3;
const ENUMERATE: i32 = 5;

const FDIERROR_CABINET_NOT_FOUND: i32 = 1;
const FDIERROR_NOT_A_CABINET: i32 = 2;
const FDIERROR_UNKNOWN_CABINET_VERSION: i32 = 3;
const FDIERROR_CORRUPT_CABINET: i32 = 4;
const FDIERROR_BAD_COMPR_TYPE: i32 = 6;
const FDIERROR_MDI_FAIL: i32 = 7;
const FDIERROR_TARGET_FILE: i32 = 8;
const FDIERROR_USER_ABORT: i32 = 11;

/// The runtime's `_O_RDONLY | _O_BINARY` and `_S_IREAD | _S_IWRITE`, with
/// which the cabinet is opened.
const OPEN_FLAGS: i32 = 0x8000;
const OPEN_MODE: i32 = 0x180;

static MSZIP: &[u8] = include_bytes!("../data/mszip.cab");
static LZX: &[u8] = include_bytes!("../data/lzx.cab");
static RESERVE: &[u8] = include_bytes!("../data/reserve.cab");

const ONE: &[u8] = b"the first file\r\n";
const FOUR: &[u8] = b"in a folder of its own\r\n";
const TWO_LENGTH: usize = 70000;

/// `sub\two.bin`'s bytes, one after another (`data/make.py`'s `words`).
#[derive(Clone, Copy)]
struct Words {
    x: u32,
    word: &'static [u8],
    at: usize,
}

impl Words {
    const fn new() -> Words {
        Words { x: 7, word: b"", at: 0 }
    }

    fn next(&mut self) -> u8 {
        const WORDS: [&[u8]; 8] = [
            b"gala ",
            b"cabinet ",
            b"folder ",
            b"block ",
            b"window ",
            b"carries ",
            b"over ",
            b"\r\n ",
        ];
        if self.at == self.word.len() {
            self.x = self.x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            self.word = WORDS[(self.x >> 24) as usize % 8];
            self.at = 0;
        }
        self.at += 1;
        self.word[self.at - 1]
    }
}

/// What the notify and write callbacks answer besides going along.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    Yes,
    /// A value of 5 where none is asked for.
    Five,
    CabinetInfoAborts,
    EnumerateAborts,
    /// 0 for the second file.
    SkipsSecond,
    AbortsAtSecond,
    CloseSaysNo,
    CloseAborts,
    /// One byte less than asked for.
    WritesShort,
    WriteFails,
    /// The number of files left changed at the first enumeration: none,
    /// one, or the last two (with the place of the third).
    None,
    First,
    LastTwo,
    /// Three left, from the first on.
    LastThree,
    /// The first file once more when all are done.
    FirstAgain,
}

/// The handle the copy callback gives for a target file.
const TARGET: isize = 1000;
/// The handles of open cabinets, from here on.
const CABINET: isize = 40;

struct State {
    /// The cabinet the callbacks serve.
    file: [u8; 8192],
    length: usize,
    /// The places in it of the open handles.
    places: [Option<usize>; 4],
    answer: Answer,
    copies: u32,
    again: bool,
    /// The file being written: its name's first letter, the bytes so far
    /// and those announced.
    target: u8,
    written: usize,
    whole: usize,
    words: Words,
    /// Blocks handed out and not given back.
    blocks: i32,
    /// The notifications as text.
    log: Text,
    /// What a callback found wrong.
    wrong: Text,
}

struct Text {
    buf: [u8; 1024],
    n: usize,
}

impl Text {
    const fn new() -> Text {
        Text { buf: [0; 1024], n: 0 }
    }

    fn bytes(&self) -> &[u8] {
        &self.buf[..self.n]
    }

    fn s(&mut self, s: &[u8]) -> &mut Text {
        for &b in s {
            if self.n < self.buf.len() {
                self.buf[self.n] = b;
                self.n += 1;
            }
        }
        self
    }

    fn dec(&mut self, v: i64) -> &mut Text {
        if v < 0 {
            self.s(b"-");
        }
        let mut d = [0u8; 20];
        let mut i = d.len();
        let mut v = v.unsigned_abs();
        loop {
            i -= 1;
            d[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.s(&d[i..])
    }

    fn hex(&mut self, v: u16) -> &mut Text {
        for shift in [12, 8, 4, 0] {
            self.s(&[b"0123456789abcdef"[usize::from(v >> shift) & 15]]);
        }
        self
    }
}

struct Global(UnsafeCell<State>);
// SAFETY: one thread; the library calls back on the calling thread.
unsafe impl Sync for Global {}

static STATE: Global = Global(UnsafeCell::new(State {
    file: [0; 8192],
    length: 0,
    places: [None; 4],
    answer: Answer::Yes,
    copies: 0,
    again: false,
    target: 0,
    written: 0,
    whole: 0,
    words: Words::new(),
    blocks: 0,
    log: Text::new(),
    wrong: Text::new(),
}));

fn state() -> &'static mut State {
    // SAFETY: one thread, and no reference is held over a call into the
    // library.
    unsafe { &mut *STATE.0.get() }
}

/// A NUL-terminated string's bytes.
fn text<'a>(p: *const u8) -> &'a [u8] {
    if p.is_null() {
        return b"(null)";
    }
    // SAFETY: the library's NUL-terminated string.
    unsafe {
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(p, n)
    }
}

extern "C" fn alloc(size: u32) -> *mut c_void {
    state().blocks += 1;
    // SAFETY: the process heap.
    unsafe { HeapAlloc(GetProcessHeap(), 0, size as usize) }
}

extern "C" fn free(p: *mut c_void) {
    state().blocks -= 1;
    // SAFETY: a block of `alloc`'s.
    unsafe { HeapFree(GetProcessHeap(), 0, p) };
}

extern "C" fn open(name: *const u8, flags: i32, mode: i32) -> isize {
    let s = state();
    if (flags, mode) != (OPEN_FLAGS, OPEN_MODE) {
        s.wrong.s(b"opened with ").hex(flags as u16).s(b" ").hex(mode as u16).s(b"; ");
    }
    if text(name) != b"C:\\cab\\a.cab" {
        return -1;
    }
    match s.places.iter().position(Option::is_none) {
        Some(i) => {
            s.places[i] = Some(0);
            CABINET + i as isize
        }
        None => -1,
    }
}

/// The index of an open cabinet's handle.
fn slot(h: isize) -> Option<usize> {
    let i = usize::try_from(h - CABINET).ok()?;
    (i < 4 && state().places[i].is_some()).then_some(i)
}

extern "C" fn read(h: isize, buf: *mut u8, size: u32) -> u32 {
    let s = state();
    let Some(i) = slot(h) else {
        s.wrong.s(b"read from handle ").dec(h as i64).s(b"; ");
        return u32::MAX;
    };
    let at = s.places[i].unwrap_or(0).min(s.length);
    let n = (size as usize).min(s.length - at);
    // SAFETY: the library's buffer of `size` bytes.
    unsafe { core::ptr::copy_nonoverlapping(s.file[at..at + n].as_ptr(), buf, n) };
    s.places[i] = Some(at + n);
    n as u32
}

extern "C" fn write(h: isize, buf: *const u8, size: u32) -> u32 {
    let s = state();
    if h != TARGET || s.target == 0 {
        s.wrong.s(b"wrote to handle ").dec(h as i64).s(b"; ");
        return u32::MAX;
    }
    match s.answer {
        Answer::WritesShort => return size - 1,
        Answer::WriteFails => return u32::MAX,
        _ => {}
    }
    // SAFETY: the library's `size` bytes.
    let data = unsafe { core::slice::from_raw_parts(buf, size as usize) };
    for &b in data {
        let want = match s.target {
            // (A file longer than its folder begins with what is there.)
            b'o' if s.whole > ONE.len() => Some(b),
            b'o' => ONE.get(s.written).copied(),
            b'f' => FOUR.get(s.written).copied(),
            b's' if s.written < TWO_LENGTH => Some(s.words.next()),
            _ => None,
        };
        if want != Some(b) {
            s.wrong.s(&[s.target]).s(b": byte ").dec(s.written as i64).s(b" differs; ");
            return u32::MAX;
        }
        s.written += 1;
    }
    size
}

extern "C" fn close(h: isize) -> i32 {
    let s = state();
    if h == TARGET && s.target != 0 {
        s.target = 0;
        return 0;
    }
    match slot(h) {
        Some(i) => s.places[i] = None,
        None => {
            s.wrong.s(b"closed handle ").dec(h as i64).s(b"; ");
        }
    }
    0
}

extern "C" fn seek(h: isize, distance: i32, from: i32) -> i32 {
    let s = state();
    let Some(i) = slot(h) else {
        s.wrong.s(b"seek on handle ").dec(h as i64).s(b"; ");
        return -1;
    };
    let base = match from {
        0 => 0,
        1 => s.places[i].unwrap_or(0) as i32,
        _ => s.length as i32,
    };
    let to = base + distance;
    s.places[i] = usize::try_from(to).ok();
    to
}

/// The fields a file's notifications share.
fn log_file(n: &Notification, what: &[u8]) {
    let log = &mut state().log;
    log.s(what).s(b" ").s(text(n.psz1)).s(b" ").dec(n.cb.into());
    log.s(b" ").hex(n.date).s(b" ").hex(n.time).s(b" ").hex(n.attributes);
    log.s(b" folder ").dec(n.folder.into()).s(b"\n");
}

extern "C" fn notify(what: i32, n: *mut Notification) -> isize {
    let s = state();
    // SAFETY: the library's notification.
    let n = unsafe { &mut *n };
    let set = u16::from_le_bytes([s.file[32], s.file[33]]);
    if n.pv as usize != 0x1234 || n.set != set || n.index != 0 {
        s.wrong.s(b"notification ").dec(what.into()).s(b": pv, set or index; ");
    }
    match what {
        CABINET_INFO => {
            s.log.s(b"cabinet next '").s(text(n.psz1)).s(b"' disk '").s(text(n.psz2));
            s.log.s(b"' path '").s(text(n.psz3)).s(b"'\n");
            match s.answer {
                Answer::CabinetInfoAborts => -1,
                Answer::Five => 5,
                _ => 0,
            }
        }
        ENUMERATE => {
            s.log.s(b"files at ").dec(n.cb.into()).s(b" left ").dec(n.folder.into()).s(b"\n");
            match s.answer {
                Answer::EnumerateAborts => return -1,
                Answer::Five => return 5,
                Answer::None if n.folder != 0 => n.folder = 0,
                Answer::First if n.folder != 0 => n.folder = 1,
                Answer::LastThree if n.folder != 0 => n.folder = 3,
                Answer::LastTwo if n.folder != 0 => {
                    n.cb = 104;
                    n.folder = 2;
                }
                Answer::FirstAgain if n.folder == 0 && !s.again => {
                    s.again = true;
                    n.cb = 52;
                    n.folder = 1;
                }
                _ => {}
            }
            0
        }
        COPY_FILE => {
            log_file(n, b"copy");
            s.copies += 1;
            match s.answer {
                Answer::SkipsSecond if s.copies == 2 => return 0,
                Answer::AbortsAtSecond if s.copies == 2 => return -1,
                _ => {}
            }
            s.target = text(n.psz1)[0];
            s.written = 0;
            s.whole = n.cb as usize;
            s.words = Words::new();
            TARGET
        }
        CLOSE_FILE_INFO => {
            log_file(n, b"close");
            let whole = match s.target {
                b'o' => ONE.len(),
                b'f' => FOUR.len(),
                b's' => TWO_LENGTH,
                _ => 0,
            };
            if s.written != whole || n.hf != TARGET {
                s.wrong.s(text(n.psz1)).s(b": ").dec(s.written as i64).s(b" bytes; ");
            }
            close(n.hf);
            match s.answer {
                Answer::CloseSaysNo => 0,
                Answer::CloseAborts => -1,
                _ => 1,
            }
        }
        _ => {
            s.wrong.s(b"notification ").dec(what.into()).s(b"; ");
            -1
        }
    }
}

fn print(t: &[u8]) {
    let mut written = 0;
    // SAFETY: our buffer; the standard output handle.
    unsafe { WriteFile(GetStdHandle(-11i32 as u32), t.as_ptr(), t.len() as u32, &mut written, 0) };
}

/// Ends the program: `case` is what failed, `got` and `want` as text.
fn fail(case: &str, got: &[u8], want: &[u8]) -> ! {
    for part in
        [NAME.as_bytes(), b": ", case.as_bytes(), b"\ngot:\n", got, b"\nwanted:\n", want, b"\n"]
    {
        print(part);
    }
    // SAFETY: plain call.
    unsafe { ExitProcess(1) }
}

/// `erf` (and the call's answer) as text.
fn outcome(ok: i32, erf: &Erf) -> Text {
    let mut t = Text::new();
    t.s(if ok != 0 { b"ok " } else { b"failed " });
    t.dec(erf.oper.into()).s(b" ").dec(erf.kind.into()).s(b" ").dec(erf.error.into());
    t
}

/// Makes `data` the cabinet, with bytes changed and cut off as asked.
fn serve(data: &[u8], patches: &[(usize, &[u8])], cut: Option<usize>, answer: Answer) {
    let s = state();
    s.file[..data.len()].copy_from_slice(data);
    for &(at, value) in patches {
        s.file[at..at + value.len()].copy_from_slice(value);
    }
    s.length = cut.unwrap_or(data.len());
    s.answer = answer;
    s.copies = 0;
    s.again = false;
    s.target = 0;
    s.log.n = 0;
    s.wrong.n = 0;
}

/// A context with this program's callbacks.
fn create(erf: *mut Erf) -> *mut c_void {
    // SAFETY: our callbacks and error block (or none).
    unsafe {
        FDICreate(
            Some(alloc),
            Some(free),
            Some(open),
            Some(read),
            Some(write),
            Some(close),
            Some(seek),
            -1,
            erf,
        )
    }
}

/// One FDICopy of the served cabinet: its outcome is `want`, the
/// notifications are `log`, and nothing is left open or allocated.
fn copy(case: &str, name: &[u8], path: &[u8], want: (i32, i32, i32), log: &[u8]) {
    let mut erf = Erf { oper: 77, kind: 77, error: 77 };
    let fdi = create(&mut erf);
    if fdi.is_null() || erf != (Erf { oper: 0, kind: 0, error: 0 }) {
        fail(case, outcome((!fdi.is_null()).into(), &erf).bytes(), b"a context, 0 0 0");
    }
    // SAFETY: NUL-terminated names; our callback.
    let ok = unsafe {
        FDICopy(fdi, name.as_ptr(), path.as_ptr(), 0, Some(notify), 0, 0x1234 as *mut c_void)
    };
    let s = state();
    if !s.wrong.bytes().is_empty() {
        fail(case, s.wrong.bytes(), b"nothing wrong in a callback");
    }
    if s.log.bytes() != log {
        fail(case, s.log.bytes(), log);
    }
    let wanted = Erf { oper: want.0, kind: want.1, error: want.2 };
    let (got, wanted) = (outcome(ok, &erf), outcome((want.2 == 0).into(), &wanted));
    if got.bytes() != wanted.bytes() {
        fail(case, got.bytes(), wanted.bytes());
    }
    // SAFETY: our context.
    let destroyed = unsafe { FDIDestroy(fdi) };
    if destroyed == 0 || s.blocks != 0 || s.target != 0 || s.places.iter().any(Option::is_some) {
        let mut t = Text::new();
        t.s(b"destroyed ").dec(destroyed.into()).s(b", blocks left ").dec(s.blocks.into());
        t.s(b", target open ").dec(s.target.into());
        fail(case, t.bytes(), b"everything closed and given back");
    }
}

const START: &[u8] = b"cabinet next '' disk '' path 'C:\\cab\\'\nfiles at 52 left 4\n";
const HEAD: &[u8] = b"cabinet next '' disk '' path 'C:\\cab\\'\n";
const ALL: &[u8] = b"cabinet next '' disk '' path 'C:\\cab\\'\n\
files at 52 left 4\n\
copy one.txt 16 5c22 1883 0020 folder 0\n\
close one.txt 0 5c22 1883 0020 folder 0\n\
copy sub\\two.bin 70000 5c22 1883 0020 folder 0\n\
close sub\\two.bin 0 5c22 1883 0020 folder 0\n\
copy three.txt 0 5c22 1883 0020 folder 0\n\
close three.txt 0 5c22 1883 0020 folder 0\n\
copy four.txt 24 5c22 1883 0020 folder 1\n\
close four.txt 0 5c22 1883 0020 folder 1\n\
files at 155 left 0\n";
const ALL_BUT_SECOND: &[u8] = b"cabinet next '' disk '' path 'C:\\cab\\'\n\
files at 52 left 4\n\
copy one.txt 16 5c22 1883 0020 folder 0\n\
close one.txt 0 5c22 1883 0020 folder 0\n\
copy sub\\two.bin 70000 5c22 1883 0020 folder 0\n\
copy three.txt 0 5c22 1883 0020 folder 0\n\
close three.txt 0 5c22 1883 0020 folder 0\n\
copy four.txt 24 5c22 1883 0020 folder 1\n\
close four.txt 0 5c22 1883 0020 folder 1\n\
files at 155 left 0\n";
const TO_SECOND: &[u8] = b"cabinet next '' disk '' path 'C:\\cab\\'\n\
files at 52 left 4\n\
copy one.txt 16 5c22 1883 0020 folder 0\n\
close one.txt 0 5c22 1883 0020 folder 0\n\
copy sub\\two.bin 70000 5c22 1883 0020 folder 0\n";
const TO_FIRST_CLOSE: &[u8] = b"cabinet next '' disk '' path 'C:\\cab\\'\n\
files at 52 left 4\n\
copy one.txt 16 5c22 1883 0020 folder 0\n\
close one.txt 0 5c22 1883 0020 folder 0\n";
const TO_FIRST_COPY: &[u8] = b"cabinet next '' disk '' path 'C:\\cab\\'\n\
files at 52 left 4\n\
copy one.txt 16 5c22 1883 0020 folder 0\n";
const FIRST: &[u8] = b"cabinet next '' disk '' path 'C:\\cab\\'\n\
files at 52 left 4\n\
copy one.txt 16 5c22 1883 0020 folder 0\n\
close one.txt 0 5c22 1883 0020 folder 0\n\
files at 76 left 0\n";
const LAST_TWO: &[u8] = b"cabinet next '' disk '' path 'C:\\cab\\'\n\
files at 52 left 4\n\
copy three.txt 0 5c22 1883 0020 folder 0\n\
close three.txt 0 5c22 1883 0020 folder 0\n\
copy four.txt 24 5c22 1883 0020 folder 1\n\
close four.txt 0 5c22 1883 0020 folder 1\n\
files at 155 left 0\n";
/// The execute attribute is told as `cb` when the file is closed, and
/// taken off the attributes.
const EXECUTE: &[u8] = b"cabinet next '' disk '' path 'C:\\cab\\'\n\
files at 52 left 4\n\
copy one.txt 16 5c22 1883 0067 folder 0\n\
close one.txt 1 5c22 1883 0027 folder 0\n\
files at 76 left 0\n";
const PAST: &[u8] = b"cabinet next '' disk '' path 'C:\\cab\\'\n\
files at 52 left 4\n\
copy one.txt 90000 5c22 1883 0020 folder 0\n";
const NO_FOLDER: &[u8] = b"cabinet next '' disk '' path 'C:\\cab\\'\n\
files at 52 left 4\n\
copy sub\\two.bin 70000 5c22 1883 0020 folder 0\n\
close sub\\two.bin 0 5c22 1883 0020 folder 0\n\
copy three.txt 0 5c22 1883 0020 folder 0\n\
close three.txt 0 5c22 1883 0020 folder 0\n\
files at 130 left 0\n";
const RESERVED: &[u8] = b"cabinet next '' disk '' path 'C:\\cab\\'\n\
files at 72 left 2\n\
copy one.txt 16 5c22 1883 0020 folder 0\n\
close one.txt 0 5c22 1883 0020 folder 0\n\
copy four.txt 24 5c22 1883 0020 folder 1\n\
close four.txt 0 5c22 1883 0020 folder 1\n\
files at 121 left 0\n";

const CAB: &[u8] = b"a.cab\0";
const PATH: &[u8] = b"C:\\cab\\\0";
const FINE: (i32, i32, i32) = (0, 0, 0);

/// FDIIsCabinet of the served file: its answer and the header's facts.
fn is_cabinet(case: &str, want: Option<Info>, error: (i32, i32, i32)) {
    const UNTOUCHED: Info =
        Info { size: -1, folders: 7, files: 7, set: 7, index: 7, reserve: 7, previous: 7, next: 7 };
    let mut erf = Erf { oper: 77, kind: 77, error: 77 };
    let fdi = create(&mut erf);
    let h = open(c"C:\\cab\\a.cab".as_ptr().cast(), OPEN_FLAGS, OPEN_MODE);
    let mut info = UNTOUCHED;
    // SAFETY: our context, handle and buffer.
    let ok = unsafe { FDIIsCabinet(fdi, h, &mut info) };
    if (ok != 0) != want.is_some()
        || info != want.unwrap_or(UNTOUCHED)
        || (erf.oper, erf.kind, erf.error) != error
    {
        let mut t = outcome(ok, &erf);
        t.s(b", size ").dec(info.size.into()).s(b" folders ").dec(info.folders.into());
        t.s(b" files ").dec(info.files.into()).s(b" set ").dec(info.set.into());
        t.s(b" index ").dec(info.index.into()).s(b" reserve ").dec(info.reserve.into());
        t.s(b" previous ").dec(info.previous.into()).s(b" next ").dec(info.next.into());
        fail(case, t.bytes(), b"the header's facts, or nothing touched");
    }
    close(h);
    // SAFETY: our context.
    unsafe { FDIDestroy(fdi) };
}

/// The first folder's first data block: its checksum, its sizes (packed at
/// 4, unpacked at 6), its data from 8 on.
fn first_block(cabinet: &[u8]) -> usize {
    u32::from_le_bytes([cabinet[36], cabinet[37], cabinet[38], cabinet[39]]) as usize
}

/// The first file's entry in `mszip.cab` and `lzx.cab`.
const FILE: usize = 52;

fn run() {
    let info = |data: &[u8], folders, files, reserve| Info {
        size: data.len() as i32,
        folders,
        files,
        set: u16::from_le_bytes([data[32], data[33]]),
        index: 0,
        reserve,
        previous: 0,
        next: 0,
    };
    serve(MSZIP, &[], None, Answer::Yes);
    is_cabinet("FDIIsCabinet", Some(info(MSZIP, 2, 4, 0)), FINE);
    serve(RESERVE, &[], None, Answer::Yes);
    is_cabinet("FDIIsCabinet with a reserve", Some(info(RESERVE, 2, 2, 1)), FINE);
    serve(ONE, &[], None, Answer::Yes);
    is_cabinet("FDIIsCabinet of a text", None, FINE);
    serve(b"", &[], None, Answer::Yes);
    is_cabinet("FDIIsCabinet of nothing", None, FINE);
    let version = (FDIERROR_UNKNOWN_CABINET_VERSION, 0x203, 1);
    serve(MSZIP, &[(25, &[2])], None, Answer::Yes);
    is_cabinet("FDIIsCabinet of version 2.3", None, version);

    serve(MSZIP, &[], None, Answer::Yes);
    copy("MSZIP", CAB, PATH, FINE, ALL);
    serve(LZX, &[], None, Answer::Yes);
    copy("LZX", CAB, PATH, FINE, ALL);
    serve(RESERVE, &[], None, Answer::Yes);
    copy("reserved areas", CAB, PATH, FINE, RESERVED);
    serve(MSZIP, &[], None, Answer::Five);
    copy("answers of 5", CAB, PATH, FINE, ALL);

    for (case, answer, log) in [
        ("the second skipped", Answer::SkipsSecond, ALL_BUT_SECOND),
        ("none left", Answer::None, START),
        ("one left", Answer::First, FIRST),
        ("the last two", Answer::LastTwo, LAST_TWO),
    ] {
        serve(MSZIP, &[], None, answer);
        copy(case, CAB, PATH, FINE, log);
    }
    // The first file once more, its folder's data read again from the
    // start.
    serve(MSZIP, &[], None, Answer::FirstAgain);
    let mut twice = Text::new();
    twice.s(ALL).s(&FIRST[START.len()..]);
    copy("the first again", CAB, PATH, FINE, twice.bytes());

    let abort = (FDIERROR_USER_ABORT, 0, 1);
    let target = (FDIERROR_TARGET_FILE, 0, 1);
    for (case, answer, want, log) in [
        ("cabinet info aborts", Answer::CabinetInfoAborts, abort, HEAD),
        ("enumerate aborts", Answer::EnumerateAborts, abort, START),
        ("abort at the second", Answer::AbortsAtSecond, abort, TO_SECOND),
        ("close aborts", Answer::CloseAborts, abort, TO_FIRST_CLOSE),
        ("close says no", Answer::CloseSaysNo, target, TO_FIRST_CLOSE),
        ("a short write", Answer::WritesShort, target, TO_FIRST_COPY),
        ("a failed write", Answer::WriteFails, target, TO_FIRST_COPY),
    ] {
        serve(MSZIP, &[], None, answer);
        copy(case, CAB, PATH, want, log);
    }

    let corrupt = (FDIERROR_CORRUPT_CABINET, 0, 1);
    serve(MSZIP, &[(first_block(MSZIP) + 5, &[0x55])], None, Answer::Yes);
    copy("a changed block", CAB, PATH, corrupt, TO_FIRST_COPY);
    serve(MSZIP, &[], Some(3000), Answer::Yes);
    copy("cut short", CAB, PATH, corrupt, TO_FIRST_COPY);
    serve(MSZIP, &[(42, &[7])], None, Answer::Yes);
    copy("compression 7", CAB, PATH, (FDIERROR_BAD_COMPR_TYPE, 0, 1), TO_FIRST_COPY);
    serve(MSZIP, &[(25, &[2])], None, Answer::Yes);
    copy("version 2.3", CAB, PATH, version, b"");
    serve(MSZIP, &[(24, &[2])], None, Answer::Yes);
    copy("version 1.2", CAB, PATH, (FDIERROR_UNKNOWN_CABINET_VERSION, 0x102, 1), b"");
    // Without a checksum it is the data itself that does not unpack.
    let unpack = (FDIERROR_MDI_FAIL, 0, 1);
    let (zip, lzx) = (first_block(MSZIP), first_block(LZX));
    for (case, cabinet, patches) in [
        ("no signature", MSZIP, &[(zip, &[0u8; 4][..]), (zip + 8, b"XX")]),
        ("not deflate", MSZIP, &[(zip, &[0; 4]), (zip + 10, &[7, 255, 255, 255])]),
        ("a block of 40000", MSZIP, &[(zip, &[0; 4]), (zip + 6, &[0x40, 0x9c])]),
        ("not LZX", LZX, &[(lzx, &[0; 4]), (lzx + 12, &[255; 40])]),
        ("a window of 4 MiB", LZX, &[(42, &[3]), (43, &[0x16])]),
    ] {
        serve(cabinet, patches, None, Answer::Yes);
        copy(case, CAB, PATH, unpack, TO_FIRST_COPY);
    }
    // Entries that cannot be: a file longer than its folder, one of a
    // folder there is not (passed over), a name without an end.
    serve(MSZIP, &[(FILE, &[0x90, 0x5f, 1, 0])], None, Answer::Yes);
    copy("a file past its folder", CAB, PATH, corrupt, PAST);
    serve(MSZIP, &[(FILE + 8, &[5])], None, Answer::LastThree);
    copy("a folder there is not", CAB, PATH, FINE, NO_FOLDER);
    serve(MSZIP, &[(FILE + 16, &[b'x'; 300])], None, Answer::Yes);
    copy("a name without an end", CAB, PATH, corrupt, START);
    // The size in the header is not looked at.
    serve(MSZIP, &[(8, &[100, 0, 0, 0])], None, Answer::Yes);
    copy("a size too small", CAB, PATH, FINE, ALL);
    let not_one = (FDIERROR_NOT_A_CABINET, 0, 1);
    serve(ONE, &[], None, Answer::Yes);
    copy("a text", CAB, PATH, not_one, b"");
    serve(b"", &[], None, Answer::Yes);
    copy("nothing", CAB, PATH, not_one, b"");
    let missing = (FDIERROR_CABINET_NOT_FOUND, 0, 1);
    serve(MSZIP, &[], None, Answer::Yes);
    copy("no such file", b"b.cab\0", PATH, missing, b"");
    copy("a path without its backslash", CAB, b"C:\\cab\0", missing, b"");
    copy("the whole path as the name", b"C:\\cab\\a.cab\0", b"\0", FINE, {
        let mut t = Text::new();
        t.s(b"cabinet next '' disk '' path ''\n").s(&ALL[HEAD.len()..]);
        // SAFETY: kept to the end of the program.
        unsafe {
            *WHOLE.0.get() = t;
            (*WHOLE.0.get()).bytes()
        }
    });

    // The execute attribute.
    serve(MSZIP, &[(FILE + 14, &[0x67])], None, Answer::First);
    copy("attributes", CAB, PATH, FINE, EXECUTE);

    // A context is used again after a failure, whose error stays.
    let mut erf = Erf { oper: 77, kind: 77, error: 77 };
    let fdi = create(&mut erf);
    for (name, want) in [(b"b.cab\0", 0), (b"a.cab\0", 1)] {
        serve(MSZIP, &[], None, Answer::Yes);
        // SAFETY: as in `copy`.
        let ok = unsafe {
            FDICopy(fdi, name.as_ptr(), PATH.as_ptr(), 0, Some(notify), 0, 0x1234 as *mut c_void)
        };
        let got = outcome(ok, &erf);
        let wanted = outcome(want, &Erf { oper: FDIERROR_CABINET_NOT_FOUND, kind: 0, error: 1 });
        if got.bytes() != wanted.bytes() {
            fail("one context twice", got.bytes(), wanted.bytes());
        }
    }
    // SAFETY: our context; NULL, which is none.
    unsafe {
        FDIDestroy(fdi);
        if FDIDestroy(core::ptr::null_mut()) != 0 {
            fail("FDIDestroy(NULL)", b"TRUE", b"FALSE");
        }
    }
    // Without an error block there is no context.
    if !create(core::ptr::null_mut()).is_null() {
        fail("FDICreate without an error block", b"a context", b"NULL");
    }
}

struct Kept(UnsafeCell<Text>);
// SAFETY: one thread.
unsafe impl Sync for Kept {}
static WHOLE: Kept = Kept(UnsafeCell::new(Text::new()));

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    run();
    print(NAME.as_bytes());
    print(b": ok\n");
    // SAFETY: plain call.
    unsafe { ExitProcess(0) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xc000_0409) }
}
