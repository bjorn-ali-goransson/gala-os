//! The console: a terminal at the other end of a byte stream. What the
//! program writes goes to it as it is (UTF-8 and VT sequences); what it
//! reads are the bytes the terminal sends, which are the key events
//! Windows makes with ENABLE_VIRTUAL_TERMINAL_INPUT.

use crate::nt::{self, Iosb, parameter};
use crate::*;
use core::ptr::null;

const NOWAIT: u16 = 2;
const NOREMOVE: u16 = 1;
const VT_INPUT: u32 = 0x200;
const LINE_INPUT: u32 = 2;
const ECHO_INPUT: u32 = 4;
const PROCESSED_INPUT: u32 = 1;

pub struct Console {
    /// The modes of its input and its output, Windows' defaults.
    modes: [u32; 2],
    code_pages: [u32; 2],
    /// The last read ended inside a UTF-8 character: what is there of it.
    part: [u8; 4],
    parts: usize,
    /// The second half of a surrogate pair there was no room for.
    low: u16,
}

impl Console {
    pub const fn new() -> Self {
        // Input: processed, line, echo, mouse, insert, quick edit,
        // extended flags. Output: processed, wrap.
        Console { modes: [0x1f7, 3], code_pages: [437; 2], part: [0; 4], parts: 0, low: 0 }
    }
}

fn console() -> *mut Console {
    // SAFETY: the address only.
    unsafe { &raw mut (*state()).console }
}

#[unsafe(no_mangle)]
pub extern "system" fn GetStdHandle(which: u32) -> Handle {
    match which.wrapping_neg() {
        n @ 10..=12 => parameter(0x20 + 8 * (n as usize - 10)),
        _ => {
            set_error(ERROR_INVALID_HANDLE);
            INVALID_HANDLE
        }
    }
}

/// 0: the console's input, 1: its output. The kernel gives a program one
/// handle for each; their numbers tell them apart.
fn side(h: Handle) -> Option<usize> {
    if file::GetFileType(h) != 2 {
        set_error(ERROR_INVALID_HANDLE);
        return None;
    }
    Some(usize::from(h != parameter::<usize>(0x20)))
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetConsoleMode(h: Handle, mode: *mut u32) -> Bool {
    let Some(side) = side(h) else { return FALSE };
    // SAFETY: the caller's output.
    unsafe { mode.write((*console()).modes[side]) };
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleMode(h: Handle, mode: u32) -> Bool {
    let Some(side) = side(h) else { return FALSE };
    let known = if side == 0 { 0x3ff } else { 0x1f };
    if mode & !known != 0 {
        return fail(ERROR_INVALID_PARAMETER);
    }
    // SAFETY: our word.
    unsafe { (*console()).modes[side] = mode };
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn GetConsoleCP() -> u32 {
    // SAFETY: our word.
    unsafe { (*console()).code_pages[0] }
}

#[unsafe(no_mangle)]
pub extern "system" fn GetConsoleOutputCP() -> u32 {
    // SAFETY: our word.
    unsafe { (*console()).code_pages[1] }
}

fn set_code_page(side: usize, page: u32) -> Bool {
    // What the console was at the start, and UTF-8.
    if page != 65001 && page != 437 {
        return fail(ERROR_INVALID_PARAMETER);
    }
    // SAFETY: our word.
    unsafe { (*console()).code_pages[side] = page };
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleCP(page: u32) -> Bool {
    set_code_page(0, page)
}

#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleOutputCP(page: u32) -> Bool {
    set_code_page(1, page)
}

/// The program's handlers, the first one first.
#[cfg(feature = "graphics")]
pub type Handlers = [usize; 8];

/// On a monitor the console's window has an X: the kernel then starts a
/// thread at `closed`. (Ctrl+C is a character to a program in raw mode.)
#[cfg(feature = "graphics")]
#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleCtrlHandler(handler: usize, add: Bool) -> Bool {
    const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
    if handler == 0 {
        return TRUE; // whether Ctrl+C is ignored
    }
    // SAFETY: the state's words.
    let handlers = unsafe { &mut (*state()).handlers };
    if add == FALSE {
        let Some(n) = handlers.iter().rposition(|&h| h == handler) else {
            return fail(ERROR_INVALID_PARAMETER);
        };
        handlers.copy_within(n + 1.., n);
        handlers[7] = 0;
        return TRUE;
    }
    let Some(free) = handlers.iter_mut().find(|h| **h == 0) else {
        missing("kernel32.dll: more than eight console handlers");
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    };
    *free = handler;
    const CLOSE_AT: u32 = 13;
    let mut block = [0; 18];
    // SAFETY: the block is ours.
    unsafe { nt::gui(CLOSE_AT, &mut block, closed as *const u8, 0) };
    TRUE
}

/// Asks the handlers, the last one first, until one says it has dealt with
/// the event; then the program is over, as after CTRL_CLOSE_EVENT on
/// Windows whatever they say.
#[cfg(feature = "graphics")]
unsafe extern "system" fn closed(event: u32) -> ! {
    // SAFETY: the state's words, and the program's PHANDLER_ROUTINEs.
    unsafe {
        let handlers = (*state()).handlers;
        for h in handlers.into_iter().rev().filter(|&h| h != 0) {
            let h: extern "system" fn(u32) -> Bool = core::mem::transmute(h);
            if h(event) != FALSE {
                break;
            }
        }
    }
    misc::ExitProcess(0xc000_013a) // STATUS_CONTROL_C_EXIT
}

/// There is no Ctrl+Break and nobody closes the console: a handler is
/// never called (Ctrl+C is a character to a program in raw mode).
#[cfg(not(feature = "graphics"))]
#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleCtrlHandler(_: usize, _: Bool) -> Bool {
    TRUE
}

/// CONSOLE_SCREEN_BUFFER_INFOEX (96 bytes). The size is the one the kernel
/// wrote in the process parameters (CountCharsX and CountCharsY). The
/// cursor's place is the terminal's alone: it says 0, 0.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetConsoleScreenBufferInfoEx(h: Handle, out: *mut u32) -> Bool {
    if side(h) != Some(1) {
        return fail(ERROR_INVALID_HANDLE);
    }
    // SAFETY: the caller's structure, whose first word is its size.
    unsafe {
        if out.is_null() || out.read() != 96 {
            return fail(ERROR_INVALID_PARAMETER);
        }
        core::ptr::write_bytes(out.add(1), 0, 23);
        let (w, h) = (parameter::<u32>(0x98) as u16, parameter::<u32>(0x9c) as u16);
        let words = out.cast::<u16>();
        let fields =
            [(2, w), (3, h), (6, 7), (9, w - 1), (10, h - 1), (11, w), (12, h), (13, 0xf5)];
        for (at, value) in fields {
            words.add(at).write(value);
        }
        for i in 0..16u32 {
            // The standard palette, 0x00BBGGRR.
            let level = |bit: u32| match (i >> bit & 1, i >> 3) {
                (1, 1) => 0xff,
                (1, _) => 0x80,
                _ => 0,
            };
            let color = match i {
                7 => 0xc0_c0c0,
                8 => 0x80_8080,
                _ => level(2) | level(1) << 8 | level(0) << 16,
            };
            out.add(8 + i as usize).write(color);
        }
    }
    TRUE
}

/// Reads the terminal's bytes, waiting for the first: how many.
fn read(h: Handle, out: &mut [u8]) -> Result<usize, u32> {
    let mut iosb = Iosb::default();
    let (data, length) = (out.as_mut_ptr(), out.len() as u32);
    // SAFETY: `out` is ours for the call.
    let status = unsafe { nt::read_file(h, 0, 0, 0, &mut iosb, data, length, null(), null()) };
    if status >> 31 != 0 { Err(status) } else { Ok(iosb.information.min(out.len())) }
}

/// Nothing has been typed that is not read yet.
fn empty(h: Handle) -> bool {
    // SAFETY: a wait of no time.
    unsafe { nt::wait(h, 0, &0) != 0 }
}

/// Up to `room` UTF-16 units of what the terminal sent, waiting for the
/// first.
unsafe fn units(h: Handle, room: usize, mut each: impl FnMut(u16)) -> Result<usize, u32> {
    // SAFETY: the console's state is ours; one thread reads the console.
    let c = unsafe { &mut *console() };
    let mut n = 0;
    if c.low != 0 && room > 0 {
        each(core::mem::take(&mut c.low));
        return Ok(1);
    }
    while n == 0 && room > 0 {
        let mut bytes = [0u8; 64];
        let start = c.parts;
        bytes[..start].copy_from_slice(&c.part[..start]);
        let most = room.min(bytes.len() - start);
        let got = start + read(h, &mut bytes[start..start + most])?;
        let mut rest = &bytes[..got];
        c.parts = 0;
        while let Some(&first) = rest.first() {
            let length = match first {
                0xc2..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf4 => 4,
                _ => 1,
            };
            if rest.len() < length && rest[1..].iter().all(|b| b & 0xc0 == 0x80) {
                c.part[..rest.len()].copy_from_slice(rest);
                c.parts = rest.len();
                break;
            }
            let whole = core::str::from_utf8(&rest[..length.min(rest.len())]);
            let ch = whole.ok().and_then(|s| s.chars().next());
            rest = &rest[if ch.is_some() { length } else { 1 }..];
            let mut pair = [0; 2];
            for &unit in ch.unwrap_or('\u{fffd}').encode_utf16(&mut pair).iter() {
                if n < room {
                    each(unit);
                    n += 1;
                } else {
                    c.low = unit;
                }
            }
        }
    }
    Ok(n)
}

/// ReadConsoleInputExW: a key pressed for each character, without a scan
/// code, as Windows does in ENABLE_VIRTUAL_TERMINAL_INPUT.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn ReadConsoleInputExW(
    h: Handle,
    records: *mut u8,
    room: u32,
    count: *mut u32,
    flags: u16,
) -> Bool {
    if side(h) != Some(0) {
        return fail(ERROR_INVALID_HANDLE);
    }
    // SAFETY: the caller's records (20 bytes each) and output.
    unsafe {
        count.write(0);
        if flags & NOREMOVE != 0 || (*console()).modes[0] & VT_INPUT == 0 {
            missing("kernel32.dll!ReadConsoleInputExW: without ENABLE_VIRTUAL_TERMINAL_INPUT");
            return fail(ERROR_NOT_SUPPORTED);
        }
        if flags & NOWAIT != 0 && (*console()).low == 0 && empty(h) {
            return TRUE;
        }
        let mut n = 0;
        let read = units(h, room as usize, |unit| {
            let r = records.add(20 * n).cast::<u16>();
            core::ptr::write_bytes(r, 0, 10);
            r.write(1); // KEY_EVENT
            r.add(2).write(1); // bKeyDown
            r.add(4).write(1); // wRepeatCount
            r.add(7).write(unit);
            n += 1;
        });
        match read {
            Ok(n) => {
                count.write(n as u32);
                TRUE
            }
            Err(status) => check(status),
        }
    }
}

fn echo(units: &[u16]) {
    // SAFETY: our text.
    unsafe {
        let mut n = 0;
        WriteConsoleW(parameter(0x28), units.as_ptr(), units.len() as u32, &mut n, null());
    }
}

/// ReadConsoleW: a line, edited with Backspace and echoed; raw characters
/// without ENABLE_LINE_INPUT.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn ReadConsoleW(
    h: Handle,
    out: *mut u16,
    room: u32,
    count: *mut u32,
    _control: *const u8,
) -> Bool {
    if side(h) != Some(0) {
        return fail(ERROR_INVALID_HANDLE);
    }
    // SAFETY: the caller's buffer of `room` units and output.
    unsafe {
        let mode = (*console()).modes[0];
        let room = room as usize;
        let mut n = 0;
        count.write(0);
        while n < room {
            let mut unit = 0;
            let most = if mode & LINE_INPUT == 0 { room } else { 1 };
            let read = units(h, most, |u| {
                unit = u;
                out.add(n).write(u);
                n += 1;
            });
            if let Err(status) = read {
                return check(status);
            }
            if mode & LINE_INPUT == 0 {
                break;
            }
            let echoes = mode & ECHO_INPUT != 0;
            match unit {
                0x0d => {
                    if mode & PROCESSED_INPUT != 0 && n < room {
                        out.add(n).write(0x0a);
                        n += 1;
                    }
                    if echoes {
                        echo(&[0x0d, 0x0a]);
                    }
                    break;
                }
                8 | 0x7f => {
                    n -= 1;
                    if n > 0 {
                        n -= 1;
                        if echoes {
                            echo(&[8, 0x20, 8]);
                        }
                    }
                }
                _ if echoes => echo(&[unit]),
                _ => {}
            }
        }
        count.write(n as u32);
    }
    TRUE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn WriteConsoleW(
    h: Handle,
    text: *const u16,
    length: u32,
    count: *mut u32,
    _reserved: *const u8,
) -> Bool {
    if side(h) != Some(1) {
        return fail(ERROR_INVALID_HANDLE);
    }
    // SAFETY: the caller's `length` units and output.
    unsafe {
        let text = core::slice::from_raw_parts(text, length as usize);
        let mut bytes = [0u8; 64];
        let mut n = 0;
        for c in char::decode_utf16(text.iter().copied()) {
            if n + 4 > bytes.len()
                && file::WriteFile(h, bytes.as_ptr(), n as u32, count, null()) == 0
            {
                return FALSE;
            }
            if n + 4 > bytes.len() {
                n = 0;
            }
            n += c.unwrap_or('\u{fffd}').encode_utf8(&mut bytes[n..]).len();
        }
        if n > 0 && file::WriteFile(h, bytes.as_ptr(), n as u32, count, null()) == 0 {
            return FALSE;
        }
        if !count.is_null() {
            count.write(length);
        }
    }
    TRUE
}
