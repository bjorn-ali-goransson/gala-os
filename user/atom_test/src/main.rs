//! The process's local atom table: what an atom's value is, how a name
//! is matched, what a delete gives back, and -- the piece this test was
//! written for -- how many string atoms the table holds.
//!
//! An atom is a `u16`. Values 1..0xBFFF are integer atoms, which are
//! their own value and are stored nowhere; 0xC000..0xFFFF name a string
//! the table keeps. So the table's capacity is not a number someone
//! chose: it is the number of values an atom has left for strings,
//! 0x10000 - 0xC000 = 16384. Office asks for more than a few hundred of
//! them while its UI starts.
//!
//! What Windows answers, measured on the pinned build:
//!
//! - A fresh table gives out 0xC000, 0xC001, ... in turn. Names match
//!   case-insensitively, and the same name added twice is the same atom
//!   with two references: it takes two deletes to free it.
//! - A freed slot is where the next new name goes.
//! - 16384 string atoms fit. The 16385th answers 0 with
//!   ERROR_NOT_ENOUGH_MEMORY (8), and every atom already in the table is
//!   still found and still names itself.
//! - An integer atom costs no slot: `MAKEINTATOM(42)` and the name
//!   "#1234" answer 42 and 1234 with a full table.
//! - A name of 255 characters is taken; 256 is refused.
//! - `GetAtomNameW` copies as much of the name as fits with its NUL and
//!   returns the characters it copied.
//! - The local table is not the global one: a local atom is not found by
//!   `GlobalFindAtomW`.
//! - `InitAtomTable` answers TRUE. It asks for hash buckets, not for
//!   room, and leaves the capacity at 16384; because it may re-make the
//!   table, nothing is checked after it here.
//!
//! Assumed of the machine it runs on: nothing. The local atom table is
//! this process's own and starts empty.
//!
//! Prints `atom_test: ok`, or `atom_test: check N failed (line L):
//! <what>, got 0x<value>` and exits with N.

#![no_std]
#![no_main]

use ntrt as _;

const NAME: &str = "atom_test";

type Handle = usize;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, overlapped: usize) -> i32;
    fn AddAtomW(name: *const u16) -> u16;
    fn FindAtomW(name: *const u16) -> u16;
    fn DeleteAtom(atom: u16) -> u16;
    fn GetAtomNameW(atom: u16, buf: *mut u16, size: i32) -> u32;
    fn InitAtomTable(size: u32) -> i32;
    fn GlobalFindAtomW(name: *const u16) -> u16;
    fn GetLastError() -> u32;
    fn SetLastError(code: u32);
    fn GetTickCount64() -> u64;
    fn ExitProcess(code: u32) -> !;
}

const ERROR_FILE_NOT_FOUND: u64 = 2;
const ERROR_INVALID_PARAMETER: u64 = 87;
const ERROR_NOT_ENOUGH_MEMORY: u64 = 8;

/// The first string atom, and the last.
const STRING_BASE: u16 = 0xc000;
const STRING_LAST: u16 = 0xffff;

/// The string atoms a local table holds: every value there is.
const SLOTS: u64 = (STRING_LAST as u64 - STRING_BASE as u64) + 1;

/// The longest name a table takes, and one character more.
const MAX_NAME: usize = 255;

/// A guard on the filling loop, so a table that never fills ends the
/// test instead of running for ever.
const NEVER: u32 = 20_000;

// ---- saying what happened --------------------------------------------

struct Line {
    buf: [u8; 400],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Self { buf: [0; 400], n: 0 }
    }

    fn s(mut self, s: &[u8]) -> Self {
        for &b in s {
            if self.n < self.buf.len() {
                self.buf[self.n] = b;
                self.n += 1;
            }
        }
        self
    }

    fn dec(self, v: u64) -> Self {
        let mut d = [0u8; 20];
        let mut i = d.len();
        let mut v = v;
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

    fn hex(self, v: u64) -> Self {
        let mut d = [0u8; 18];
        d[0] = b'0';
        d[1] = b'x';
        for i in 0..16 {
            d[2 + i] = b"0123456789abcdef"[((v >> (60 - 4 * i)) & 0xf) as usize];
        }
        self.s(&d)
    }

    fn print(self) {
        let mut written = 0;
        // SAFETY: our buffer; the standard output handle.
        unsafe {
            WriteFile(
                GetStdHandle(-11i32 as u32),
                self.buf.as_ptr(),
                self.n as u32,
                &mut written,
                0,
            )
        };
    }
}

fn info(what: &[u8], v: u64) {
    Line::new().s(NAME.as_bytes()).s(b": info ").s(what).s(b" ").dec(v).s(b"\r\n").print();
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64, what: &[u8]) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        Line::new()
            .s(NAME.as_bytes())
            .s(b": check ")
            .dec(u64::from(self.0))
            .s(b" failed (line ")
            .dec(u64::from(core::panic::Location::caller().line()))
            .s(b"): ")
            .s(what)
            .s(b", got ")
            .hex(got)
            .s(b"\r\n")
            .print();
        Err(self.0)
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64, what: &[u8]) -> Result<(), u32> {
        self.ok(got == want, got, what)
    }
}

// ---- names -----------------------------------------------------------

/// A NUL-terminated wide name built in place. The buffer is zeroed and
/// the last character is never written, so there is always a NUL.
struct W {
    buf: [u16; 300],
    n: usize,
}

impl W {
    fn new() -> Self {
        W { buf: [0; 300], n: 0 }
    }

    fn s(mut self, s: &str) -> Self {
        for b in s.bytes() {
            if self.n + 1 < self.buf.len() {
                self.buf[self.n] = u16::from(b);
                self.n += 1;
            }
        }
        self
    }

    fn dec(mut self, v: u32) -> Self {
        let mut d = [0u8; 10];
        let mut i = d.len();
        let mut v = v;
        loop {
            i -= 1;
            d[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        for &b in &d[i..] {
            if self.n + 1 < self.buf.len() {
                self.buf[self.n] = u16::from(b);
                self.n += 1;
            }
        }
        self
    }

    /// `times` more of one character, for a name of a wanted length.
    fn rep(mut self, c: u8, times: usize) -> Self {
        for _ in 0..times {
            if self.n + 1 < self.buf.len() {
                self.buf[self.n] = u16::from(c);
                self.n += 1;
            }
        }
        self
    }

    fn ptr(&self) -> *const u16 {
        self.buf.as_ptr()
    }
}

/// The name of the nth atom the filling loop adds.
fn filler(n: u32) -> W {
    W::new().s("gala.fill.").dec(n)
}

/// Whether a buffer GetAtomNameW filled holds `want` and its NUL.
fn same(buf: &[u16; 300], want: &W) -> bool {
    buf[want.n] == 0 && buf[..want.n] == want.buf[..want.n]
}

// ---- the calls, with their unsafe in one place -----------------------

fn add(name: &W) -> u16 {
    // SAFETY: a NUL-terminated name of ours.
    unsafe { AddAtomW(name.ptr()) }
}

/// AddAtomW(MAKEINTATOM(v)): the value itself, passed as a pointer.
fn add_int(v: u16) -> u16 {
    // SAFETY: an integer atom is passed in place of a pointer, as
    // MAKEINTATOM makes one.
    unsafe { AddAtomW(v as usize as *const u16) }
}

fn find(name: &W) -> u16 {
    // SAFETY: a NUL-terminated name of ours.
    unsafe { FindAtomW(name.ptr()) }
}

fn global_find(name: &W) -> u16 {
    // SAFETY: a NUL-terminated name of ours.
    unsafe { GlobalFindAtomW(name.ptr()) }
}

fn delete(atom: u16) -> u16 {
    // SAFETY: no memory of ours is named.
    unsafe { DeleteAtom(atom) }
}

fn atom_name(atom: u16, buf: &mut [u16; 300], size: i32) -> u32 {
    // SAFETY: our buffer, and `size` is within it.
    unsafe { GetAtomNameW(atom, buf.as_mut_ptr(), size) }
}

fn last_error() -> u64 {
    // SAFETY: no arguments.
    u64::from(unsafe { GetLastError() })
}

/// Clear the last error, so that the next call's is its own.
fn clear_error() {
    // SAFETY: no arguments.
    unsafe { SetLastError(0) };
}

fn ticks() -> u64 {
    // SAFETY: no arguments.
    unsafe { GetTickCount64() }
}

// ---- the checks ------------------------------------------------------

/// What an atom's value is, what matching a name means, and what a
/// delete gives back.
fn values(c: &mut Checks) -> Result<(), u32> {
    let one = W::new().s("gala.atom.one");
    let two = W::new().s("gala.atom.two");
    let upper = W::new().s("GALA.ATOM.ONE");

    c.eq(add(&one).into(), STRING_BASE.into(), b"the first string atom of a fresh table")?;
    c.eq(add(&two).into(), (STRING_BASE + 1).into(), b"the second, the value after it")?;
    c.eq(add(&upper).into(), STRING_BASE.into(), b"the same name in another case, the same atom")?;
    c.eq(find(&upper).into(), STRING_BASE.into(), b"found whatever the case")?;

    c.eq(delete(STRING_BASE).into(), 0, b"one of the two references given back")?;
    c.eq(find(&one).into(), STRING_BASE.into(), b"still there: added twice, deleted once")?;
    c.eq(delete(STRING_BASE).into(), 0, b"the last reference")?;
    clear_error();
    c.eq(find(&one).into(), 0, b"and now it is gone")?;
    c.eq(last_error(), ERROR_FILE_NOT_FOUND, b"a name that is not there: ERROR_FILE_NOT_FOUND")?;

    let three = W::new().s("gala.atom.three");
    c.eq(add(&three).into(), STRING_BASE.into(), b"a freed slot is where the next name goes")?;

    c.eq(global_find(&three).into(), 0, b"a local atom is not in the global table")?;
    Ok(())
}

/// How long a name may be, and what GetAtomNameW copies.
fn names(c: &mut Checks) -> Result<(), u32> {
    let longest = W::new().s("g").rep(b'a', MAX_NAME - 1);
    let atom = add(&longest);
    c.ok(atom != 0, atom.into(), b"a name of 255 characters is taken")?;

    let too_long = W::new().s("g").rep(b'a', MAX_NAME);
    clear_error();
    c.eq(add(&too_long).into(), 0, b"a name of 256 characters is refused")?;
    c.eq(last_error(), ERROR_INVALID_PARAMETER, b"...with ERROR_INVALID_PARAMETER")?;

    let mut buf = [0u16; 300];
    c.eq(atom_name(atom, &mut buf, 300).into(), MAX_NAME as u64, b"the whole name is copied")?;
    c.eq(buf[MAX_NAME].into(), 0, b"...with its NUL")?;
    c.eq(buf[0].into(), u64::from(b'g'), b"...and it is the name that went in")?;

    buf = [0u16; 300];
    c.eq(atom_name(atom, &mut buf, 5).into(), 4, b"as much of the name as fits with its NUL")?;
    c.eq(buf[4].into(), 0, b"...which is there")?;
    c.eq(buf[3].into(), u64::from(b'a'), b"...after four characters of the name")?;

    c.eq(delete(atom).into(), 0, b"the long name given back")?;
    Ok(())
}

/// The table's capacity: every value an atom has left for strings.
fn capacity(c: &mut Checks) -> Result<(), u32> {
    let began = ticks();
    let mut added = 0u32;
    let mut last = 0u16;
    clear_error();
    while added < NEVER {
        let atom = add(&filler(added));
        if atom == 0 {
            break;
        }
        last = atom;
        added += 1;
    }
    info(b"atoms added", u64::from(added));
    info(b"fill ms", ticks() - began);

    // Two slots are taken already (gala.atom.two and gala.atom.three),
    // so the fill takes all the rest.
    c.eq(u64::from(added), SLOTS - 2, b"string atoms a local table holds, beside the two in it")?;
    c.eq(last.into(), STRING_LAST.into(), b"the last one is the last value an atom has")?;
    c.eq(last_error(), ERROR_NOT_ENOUGH_MEMORY, b"the wall is ERROR_NOT_ENOUGH_MEMORY")?;

    // A full table is a table that still answers for everything in it.
    c.eq(find(&filler(0)).into(), (STRING_BASE + 2).into(), b"the first name filled in")?;
    c.eq(find(&filler(added - 1)).into(), STRING_LAST.into(), b"the last one")?;
    let mut buf = [0u16; 300];
    let middle = filler(added / 2);
    let atom = find(&middle);
    let copied = atom_name(atom, &mut buf, 300);
    c.eq(copied.into(), middle.n as u64, b"a name out of the middle of a full table")?;
    c.ok(same(&buf, &middle), atom.into(), b"...is the name that went in")?;
    Ok(())
}

/// What a full table still does, and what makes room in one.
fn full(c: &mut Checks) -> Result<(), u32> {
    c.eq(add_int(42).into(), 42, b"an integer atom costs no slot, full table or not")?;
    c.eq(add(&W::new().s("#1234")).into(), 1234, b"and neither does a \"#n\" name")?;

    clear_error();
    c.eq(add(&W::new().s("gala.one.more")).into(), 0, b"a new name has nowhere to go")?;
    c.eq(last_error(), ERROR_NOT_ENOUGH_MEMORY, b"...ERROR_NOT_ENOUGH_MEMORY")?;

    let filled = filler(0);
    let again = add(&filled);
    c.eq(again.into(), (STRING_BASE + 2).into(), b"a name already there needs no room")?;
    c.eq(delete(again).into(), 0, b"the reference that add took, given back")?;

    c.eq(delete(STRING_BASE).into(), 0, b"a slot freed")?;
    let atom = add(&W::new().s("gala.after.delete"));
    c.ok(atom != 0, atom.into(), b"makes room for exactly one name")?;
    clear_error();
    c.eq(add(&W::new().s("gala.one.too.many")).into(), 0, b"and no more than one")?;
    c.eq(last_error(), ERROR_NOT_ENOUGH_MEMORY, b"...ERROR_NOT_ENOUGH_MEMORY")?;
    Ok(())
}

/// InitAtomTable asks for hash buckets, not for room. Nothing is
/// checked after it: it may re-make the table under us.
fn init_table(c: &mut Checks) -> Result<(), u32> {
    // SAFETY: no memory of ours is named.
    let r = unsafe { InitAtomTable(37) };
    c.ok(r != 0, r as u32 as u64, b"InitAtomTable answers TRUE")
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    values(&mut c)?;
    names(&mut c)?;
    capacity(&mut c)?;
    full(&mut c)?;
    init_table(&mut c)?;
    info(b"checks", u64::from(c.0));
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            Line::new().s(NAME.as_bytes()).s(b": ok\r\n").print();
            0
        }
        Err(n) => n,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xc000_0409) }
}
