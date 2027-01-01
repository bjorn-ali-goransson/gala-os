//! gala's user32.dll: windows on the desktop, classes, messages and
//! painting (window.rs), and the text helpers console programs import.

#![no_std]
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

extern crate alloc;

// The global allocator (combo boxes' item lists).
use gala_heap as _;

mod accel;
mod caret;
mod ccd;
mod clipboard;
mod combo;
mod controls;
mod dde;
mod dialog;
mod dpi;
mod effects;
mod extra;
mod foreign;
mod hook;
mod icon;
mod info;
mod input;
mod keyboard;
mod listbox;
mod menu;
mod message;
mod monitor;
// PNG-compressed icons: gdiplus's decoder, one source for both DLLs.
#[path = "../../gdiplus/src/png.rs"]
mod png;
mod pointer;
mod power;
mod rect;
mod scroll;
mod session;
mod spi;
mod surface;
mod tabbed;
mod text;
mod timer;
mod track;
mod tree;
mod uia;
mod unimplemented;
mod window;
mod winevent;
mod winsta;
mod wsprintf;

// The 32-bit build (SysWOW64's user32) takes the memory routines, 64-bit
// division helpers and unwind personality from ntrt's x86 runtime: a
// raw-dylib import does not give the symbols the compiler calls there
// (ARCHITECTURE "Plan: WOW64").
#[cfg(target_arch = "x86")]
use ntrt as _;

// The two of them user32 calls itself: ntrt's on x86 (no link: they are in
// the same image).
#[cfg(target_arch = "x86")]
unsafe extern "C" {
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn strlen(s: *const u8) -> usize;
}

#[cfg(not(target_arch = "x86"))]
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn strlen(s: *const u8) -> usize;
    fn __CxxFrameHandler3();
    // The stack probe for frames over a page (ntdll exports it).
    fn __chkstk();
}

/// MSVC-target codegen references this marker symbol directly, so it cannot
/// come from an import. (It becomes a harmless extra data export.) On x86,
/// ntrt's.
#[cfg(not(target_arch = "x86"))]
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn FindResourceExW(module: usize, kind: usize, name: usize, lang: u16) -> usize;
    fn LoadResource(module: usize, res: usize) -> *const u16;
    fn SizeofResource(module: usize, res: usize) -> u32;
    fn WideCharToMultiByte(
        cp: u32,
        flags: u32,
        w: *const u16,
        n: i32,
        s: *mut u8,
        m: i32,
        default: *const u8,
        used: *mut i32,
    ) -> i32;
}

// ---- Messages and windows: gala has no windows, so no messages ----

/// CharToOemBuffA(src, dst, length): ANSI to the OEM code page. gala's
/// code pages are the same (UTF-8 for ANSI text), so this copies.
#[unsafe(no_mangle)]
pub extern "system" fn CharToOemBuffA(src: *const u8, dst: *mut u8, length: u32) -> i32 {
    if src.is_null() || dst.is_null() {
        return 0;
    }
    // SAFETY: the caller's buffers of `length` bytes (they may be the same).
    unsafe { memmove(dst, src, length as usize) };
    1
}

/// CharToOemBuffW(lpszSrc, lpszDst, cchDstLength): UTF-16 to the OEM code
/// page (WideCharToMultiByte with CP_OEMCP), `length` characters into as
/// many bytes.
#[unsafe(no_mangle)]
pub extern "system" fn CharToOemBuffW(src: *const u16, dst: *mut u8, length: u32) -> i32 {
    if src.is_null() || dst.is_null() || length > i32::MAX as u32 {
        return 0;
    }
    let n = length as i32;
    // SAFETY: the caller's buffers of `length` characters and bytes.
    let done = unsafe {
        WideCharToMultiByte(1, 0, src, n, dst, n, core::ptr::null(), core::ptr::null_mut())
    };
    i32::from(done != 0 || length == 0)
}

/// OemToCharBuffA(lpszSrc, lpszDst, cchDstLength): OEM to ANSI; gala's
/// two code pages are the same, so this copies.
#[unsafe(no_mangle)]
pub extern "system" fn OemToCharBuffA(src: *const u8, dst: *mut u8, length: u32) -> i32 {
    CharToOemBuffA(src, dst, length)
}

/// OemToCharA(pSrc, pDst): as OemToCharBuffA up to the NUL (copied too).
#[unsafe(no_mangle)]
pub extern "system" fn OemToCharA(src: *const u8, dst: *mut u8) -> i32 {
    if src.is_null() || dst.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated string and a buffer as long.
    unsafe { CharToOemBuffA(src, dst, strlen(src) as u32 + 1) }
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn SetLastError(code: u32);
    fn GetStdHandle(which: u32) -> usize;
    fn WriteFile(h: usize, buf: *const u8, len: u32, written: *mut u32, ov: usize) -> i32;
}

/// Sets the thread's last error.
/// The ledger names of png.rs's limits, and its way to record.
pub(crate) const PNG_GAMA: &[u8] = b"user32.dll!png(gAMA not applied)";
pub(crate) const PNG_INTERLACED: &[u8] = b"user32.dll!png(interlaced)";

pub(crate) fn record(what: &[u8], detail: u64) {
    window::unsupported(what, detail);
}

pub(crate) fn set_last_error(code: u32) {
    // SAFETY: a plain call.
    unsafe { SetLastError(code) };
}

/// CharNextExA: the next character of an ANSI string (gala's ANSI code
/// page is UTF-8: the next UTF-8 sequence); at the NUL, the NUL itself.
#[unsafe(no_mangle)]
pub extern "system" fn CharNextExA(_code_page: u16, s: *const u8, _flags: u32) -> *const u8 {
    if s.is_null() {
        return s;
    }
    // SAFETY: the caller's NUL-terminated string.
    unsafe {
        if *s == 0 {
            return s;
        }
        let mut p = s.add(1);
        while *p & 0xc0 == 0x80 {
            p = p.add(1);
        }
        p
    }
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetStringTypeW(kind: u32, s: *const u16, n: i32, out: *mut u16) -> i32;
    fn LCMapStringW(lcid: u32, flags: u32, src: *const u16, n: i32, dst: *mut u16, m: i32) -> i32;
}

const LCMAP_LOWERCASE: u32 = 0x100;
const LCMAP_UPPERCASE: u32 = 0x200;

/// Maps `n` characters at `s` in place (LCMapStringW of the user locale,
/// through a buffer: source and destination may not overlap), in chunks.
fn map_case(s: *mut u16, n: usize, flags: u32) {
    let mut done = 0;
    while done < n {
        let chunk = (n - done).min(256);
        let mut buf = [0u16; 256];
        // SAFETY: `chunk` characters of the caller's string, and our buffer.
        unsafe {
            let src = s.add(done);
            if LCMapStringW(0x0400, flags, src, chunk as i32, buf.as_mut_ptr(), 256) as usize
                == chunk
            {
                core::ptr::copy_nonoverlapping(buf.as_ptr(), src, chunk);
            }
        }
        done += chunk;
    }
}

/// The length of the NUL-terminated string at `s`.
fn wide_len(s: *const u16) -> usize {
    let mut n = 0;
    // SAFETY: the caller's NUL-terminated string.
    while unsafe { *s.add(n) } != 0 {
        n += 1;
    }
    n
}

/// CharUpperW: a string converted in place (returned), or, when the high
/// word of the argument is zero, the one character in its low word.
#[unsafe(no_mangle)]
pub extern "system" fn CharUpperW(s: *mut u16) -> *mut u16 {
    if (s as usize) >> 16 == 0 {
        let mut c = s as usize as u16;
        map_case(&mut c, 1, LCMAP_UPPERCASE);
        return c as usize as *mut u16;
    }
    map_case(s, wide_len(s), LCMAP_UPPERCASE);
    s
}

/// IsCharLowerW: whether the character is a lower-case letter
/// (C1_LOWER of GetStringTypeW).
#[unsafe(no_mangle)]
pub extern "system" fn IsCharLowerW(c: u16) -> i32 {
    const CT_CTYPE1: u32 = 1;
    const C1_LOWER: u16 = 0x0002;
    let mut kind = 0u16;
    // SAFETY: one character in, one class out.
    let ok = unsafe { GetStringTypeW(CT_CTYPE1, &c, 1, &mut kind) };
    i32::from(ok != 0 && kind & C1_LOWER != 0)
}

/// CharLowerW: as CharUpperW, to lower case.
#[unsafe(no_mangle)]
pub extern "system" fn CharLowerW(s: *mut u16) -> *mut u16 {
    if (s as usize) >> 16 == 0 {
        let mut c = s as usize as u16;
        map_case(&mut c, 1, LCMAP_LOWERCASE);
        return c as usize as *mut u16;
    }
    map_case(s, wide_len(s), LCMAP_LOWERCASE);
    s
}

/// CharUpperBuffW: `n` characters converted in place; returns `n`.
#[unsafe(no_mangle)]
pub extern "system" fn CharUpperBuffW(s: *mut u16, n: u32) -> u32 {
    if s.is_null() {
        return 0;
    }
    map_case(s, n as usize, LCMAP_UPPERCASE);
    n
}

/// CharLowerBuffW: as CharUpperBuffW, to lower case.
#[unsafe(no_mangle)]
pub extern "system" fn CharLowerBuffW(s: *mut u16, n: u32) -> u32 {
    if s.is_null() {
        return 0;
    }
    map_case(s, n as usize, LCMAP_LOWERCASE);
    n
}

/// CharNextW: the next character (at the NUL, the NUL itself).
#[unsafe(no_mangle)]
pub extern "system" fn CharNextW(s: *const u16) -> *const u16 {
    // SAFETY: the caller's NUL-terminated string.
    if s.is_null() || unsafe { *s } == 0 { s } else { s.wrapping_add(1) }
}

/// CharPrevW(start, current): the character before `current`, or
/// `start` when `current` is at it (or before it).
#[unsafe(no_mangle)]
pub extern "system" fn CharPrevW(start: *const u16, current: *const u16) -> *const u16 {
    if current.is_null() || current <= start { start } else { current.wrapping_sub(1) }
}

/// CharNextA: CharNextExA in the ANSI code page.
#[unsafe(no_mangle)]
pub extern "system" fn CharNextA(s: *const u8) -> *const u8 {
    CharNextExA(0, s, 0)
}

/// MessageBoxA: as MessageBoxW (the text to standard error, IDOK).
#[unsafe(no_mangle)]
pub extern "system" fn MessageBoxA(
    window: usize,
    text: *const u8,
    caption: *const u8,
    kind: u32,
) -> i32 {
    let (mut t, mut c) = ([0u16; 1024], [0u16; 256]);
    let widen = |s: *const u8, out: &mut [u16]| -> *const u16 {
        if s.is_null() {
            return core::ptr::null();
        }
        let mut n = 0;
        // SAFETY: the caller's NUL-terminated string (ASCII is kept, other
        // bytes become '?').
        unsafe {
            while *s.add(n) != 0 && n < out.len() - 1 {
                let b = *s.add(n);
                out[n] = if b < 0x80 { b.into() } else { u16::from(b'?') };
                n += 1;
            }
        }
        out[n] = 0;
        out.as_ptr()
    };
    let (text, caption) = (widen(text, &mut t), widen(caption, &mut c));
    MessageBoxW(window, text, caption, kind)
}

/// The ledger name a message box is kept under, and the most of the
/// text that fits beside it: a user name there is at most
/// `ledger::USER_NAME_LEN` bytes (96) of printable ASCII, and the
/// closing bracket is the last of them.
const BOX: &[u8] = b"user32.dll!MessageBoxW(";
const BOX_NAME: usize = 96;

/// MessageBoxW: no dialog on the desktop; the caption and the text go to
/// standard error, the answer is IDOK as if its only button had been
/// pressed, and what was said goes to the ledger -- `user32.dll!
/// MessageBoxW(<the text>)`, the kind as its detail -- which gives it
/// the time and the count it gives every gap.
///
/// A program that gives up says so in a box and leaves nothing else
/// behind: Word's startup ends in one, and the two lines this used to
/// write on the program's own standard error carry no time, no process
/// and no caller, so a run that ended that way said nowhere that it
/// had. The ledger's dump and the triage's "gaps hit last" now carry the
/// sentence itself. Which of the program's own frames asked for the box
/// is the stack at that write, which is `stack_at=`'s question and not
/// this one (OBSERVABILITY, "The stack at a system call":
/// `stack_at=NtWriteFile stack_from=user32` names the caller and passes
/// over every other write the program makes).
#[unsafe(no_mangle)]
pub extern "system" fn MessageBoxW(
    _window: usize,
    text: *const u16,
    caption: *const u16,
    kind: u32,
) -> i32 {
    /// The caller's UTF-16 string as ASCII in `buf` (anything else
    /// '?'), written to standard error with CRLF after it; the length of
    /// the string itself. A null string writes nothing and is empty.
    fn say(s: *const u16, buf: &mut [u8; 1024]) -> usize {
        if s.is_null() {
            return 0;
        }
        let mut n = 0;
        // SAFETY: the caller's NUL-terminated UTF-16 string.
        unsafe {
            let mut i = 0;
            while *s.add(i) != 0 && n < buf.len() - 2 {
                let c = *s.add(i);
                buf[n] = if c < 0x80 { c as u8 } else { b'?' };
                n += 1;
                i += 1;
            }
        }
        buf[n] = b'\r';
        buf[n + 1] = b'\n';
        let mut written = 0;
        // SAFETY: a valid buffer of n + 2 bytes.
        unsafe {
            WriteFile(GetStdHandle(-12i32 as u32), buf.as_ptr(), (n + 2) as u32, &mut written, 0)
        };
        n
    }
    let mut buf = [0u8; 1024];
    say(caption, &mut buf);
    let said = say(text, &mut buf);

    // The text in the ledger's name, cut to what fits beside the prefix
    // and the bracket, with anything the ledger would refuse (a
    // character that is not printable ASCII, a quote, a backslash) as a
    // dot: a name it refuses is counted under `?user` and says nothing,
    // and what a box says is a program's own text and not ours.
    let mut name = [0u8; BOX_NAME];
    name[..BOX.len()].copy_from_slice(BOX);
    let said = said.min(BOX_NAME - BOX.len() - 1);
    for (at, &byte) in buf[..said].iter().enumerate() {
        name[BOX.len() + at] = match byte {
            b'"' | b'\\' => b'.',
            0x20..=0x7e => byte,
            _ => b'.',
        };
    }
    name[BOX.len() + said] = b')';
    record(&name[..BOX.len() + said + 1], kind.into());
    1 // IDOK
}

/// DllMain (the entry point our link flags name). DLL_PROCESS_ATTACH: the
/// process connects to its window station and desktop, and user32 does not
/// load where it cannot (a program that imports it ends with
/// STATUS_DLL_INIT_FAILED), as on Windows. It has to be now: a sandbox's
/// child may reach its desktop only while it starts. DLL_THREAD_DETACH:
/// the ending thread's windows are destroyed with it.
#[unsafe(no_mangle)]
pub extern "system" fn mainCRTStartup(_instance: usize, reason: u32, _reserved: usize) -> i32 {
    const DLL_PROCESS_ATTACH: u32 = 1;
    const DLL_THREAD_DETACH: u32 = 3;
    match reason {
        DLL_PROCESS_ATTACH => return i32::from(winsta::connect()),
        DLL_THREAD_DETACH => window::thread_ended(),
        _ => {}
    }
    1
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// String `id` of the module's string table: RT_STRING block id / 16 + 1
/// holds 16 counted UTF-16 strings (ids 16 * (block - 1) and up), as the
/// resource format documents. Its text (not terminated), or None.
fn string_resource(module: usize, id: u32) -> Option<&'static [u16]> {
    let block = (id >> 4) as usize + 1;
    // SAFETY: plain calls; the resource's words inside the mapped image.
    unsafe {
        let res = FindResourceExW(module, 6, block & 0xffff, 0); // RT_STRING
        if res == 0 {
            return None;
        }
        let data = LoadResource(module, res);
        let words = SizeofResource(module, res) as usize / 2;
        let block = core::slice::from_raw_parts(data, words);
        let mut at = 0;
        for _ in 0..id & 15 {
            at += 1 + usize::from(*block.get(at)?);
        }
        let len = usize::from(*block.get(at)?);
        block.get(at + 1..at + 1 + len)
    }
}

/// LoadStringW: copies the string (truncated to the buffer, terminated)
/// and returns its length; with a zero-sized buffer, stores a read-only
/// pointer to the resource's own text instead. 0 when there is none.
#[unsafe(no_mangle)]
pub extern "system" fn LoadStringW(instance: usize, id: u32, buf: *mut u16, max: i32) -> i32 {
    if buf.is_null() {
        return 0;
    }
    let text = string_resource(instance, id).unwrap_or(&[]);
    // SAFETY: the caller's buffer of `max` characters (or a pointer's place).
    unsafe {
        if max == 0 {
            *buf.cast::<*const u16>() =
                if text.is_empty() { core::ptr::null() } else { text.as_ptr() };
            return text.len() as i32;
        }
        let n = text.len().min(max as usize - 1);
        core::ptr::copy_nonoverlapping(text.as_ptr(), buf, n);
        *buf.add(n) = 0;
        n as i32
    }
}

/// LoadStringA: the string in the ANSI code page, truncated to the buffer.
#[unsafe(no_mangle)]
pub extern "system" fn LoadStringA(instance: usize, id: u32, buf: *mut u8, max: i32) -> i32 {
    if buf.is_null() || max <= 0 {
        return 0;
    }
    let text = string_resource(instance, id).unwrap_or(&[]);
    // SAFETY: the caller's buffer of `max` bytes.
    unsafe {
        let n = WideCharToMultiByte(
            0,
            0,
            text.as_ptr(),
            text.len() as i32,
            buf,
            max - 1,
            core::ptr::null(),
            core::ptr::null_mut(),
        )
        .max(0);
        *buf.add(n as usize) = 0;
        n
    }
}
