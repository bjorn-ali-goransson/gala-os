//! Where typed text goes: what the dialog manager would type into, and,
//! on gala, the desktop's on-screen keyboard that follows it (the
//! browser's page shows a phone's keyboard then; ARCHITECTURE "Where
//! typed text goes").
//!
//! Expected results are Windows' as Microsoft documents WM_GETDLGCODE and
//! as Wine's tests record it on Windows (user32 edit.c, button.c): a
//! single-line edit control answers DLGC_WANTCHARS | DLGC_HASSETSEL |
//! DLGC_WANTARROWS (0x89), read-only or not; a push button
//! DLGC_BUTTON | DLGC_UNDEFPUSHBUTTON (0x2020). SetFocus moves GetFocus.
//!
//! On gala, user32 asks the new focus WM_GETDLGCODE and marks its
//! top-level window's record when the focus takes text (FLAG_TEXT_FOCUS);
//! the desktop then logs where typing goes, which the scenario expects:
//! the edit takes it (`desktop: typing goes to window N
//! 'text_focus_test'`), the button gives it up (`desktop: typing goes
//! nowhere`), the read-only edit leaves it nowhere, the edit takes it
//! again and it goes nowhere once the window is gone. The program prints
//! a line after each step, so the log shows each step's line beside it;
//! the desktop's decision itself has host unit tests (`typing_follows`).
//!
//! Prints `text_focus_test: ok`, or `text_focus_test: check N got X want
//! Y (line L)` and exits with N.

#![no_std]
#![no_main]

use ntrt::*;

type Hwnd = usize;

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: Hwnd,
        menu: usize,
        instance: usize,
        param: usize,
    ) -> Hwnd;
    fn DestroyWindow(hwnd: Hwnd) -> i32;
    fn ShowWindow(hwnd: Hwnd, cmd: i32) -> i32;
    fn SetForegroundWindow(hwnd: Hwnd) -> i32;
    fn SetFocus(hwnd: Hwnd) -> Hwnd;
    fn GetFocus() -> Hwnd;
    fn SendMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
}

const WM_GETDLGCODE: u32 = 0x0087;
const WS_OVERLAPPEDWINDOW: u32 = 0x00cf_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_BORDER: u32 = 0x0080_0000;
const ES_READONLY: u32 = 0x0800;
const BS_PUSHBUTTON: u32 = 0;
const SW_SHOW: i32 = 5;

/// ASCII as UTF-16 with its terminator.
const fn wide<const N: usize>(s: &[u8]) -> [u16; N] {
    let mut out = [0u16; N];
    let mut i = 0;
    while i < s.len() {
        out[i] = s[i] as u16;
        i += 1;
    }
    out
}

static STATIC: [u16; 7] = wide(b"Static");
static EDIT: [u16; 5] = wide(b"Edit");
static BUTTON: [u16; 7] = wide(b"Button");
static TITLE: [u16; 16] = wide(b"text_focus_test");
static OK: [u16; 3] = wide(b"OK");

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn eq(&mut self, got: usize, want: usize) -> Result<(), u32> {
        self.0 += 1;
        if got == want {
            return Ok(());
        }
        print("text_focus_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        write_file(stdout(), &hex32(got as u32));
        print(" want ");
        write_file(stdout(), &hex32(want as u32));
        check_line(core::panic::Location::caller().line());
        print("\r\n");
        Err(self.0)
    }
}

fn child(class: &[u16], style: u32, y: i32, parent: Hwnd) -> Hwnd {
    // SAFETY: NUL-terminated class and title; a window of ours as parent.
    unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            OK.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            10,
            y,
            200,
            24,
            parent,
            0,
            0,
            0,
        )
    }
}

/// The focus to `hwnd`, then a pause for the desktop's log line to land
/// before the program's own (a reader of the log sees which step moved
/// it).
fn focus(c: &mut Checks, hwnd: Hwnd, said: &str) -> Result<(), u32> {
    // SAFETY: a window of ours.
    unsafe { SetFocus(hwnd) };
    // SAFETY: a plain call.
    c.eq(unsafe { GetFocus() }, hwnd)?;
    delay(-2_000_000);
    print(said);
    Ok(())
}

fn run() -> Result<(), u32> {
    let c = &mut Checks(0);
    // A top-level window. Its class is the system's Static: no window
    // procedure of our own is needed for what this test asks.
    // SAFETY: NUL-terminated class and title.
    let top = unsafe {
        CreateWindowExW(
            0,
            STATIC.as_ptr(),
            TITLE.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            100,
            100,
            400,
            200,
            0,
            0,
            0,
            0,
        )
    };
    c.eq((top != 0) as usize, 1)?;
    let edit = child(&EDIT, WS_BORDER, 10, top);
    let read_only = child(&EDIT, WS_BORDER | ES_READONLY, 40, top);
    let button = child(&BUTTON, BS_PUSHBUTTON, 70, top);
    c.eq((edit != 0 && read_only != 0 && button != 0) as usize, 1)?;

    // What the dialog manager would ask each of them.
    // SAFETY: windows of ours.
    unsafe {
        c.eq(SendMessageW(edit, WM_GETDLGCODE, 0, 0) as usize, 0x89)?;
        c.eq(SendMessageW(read_only, WM_GETDLGCODE, 0, 0) as usize, 0x89)?;
        c.eq(SendMessageW(button, WM_GETDLGCODE, 0, 0) as usize, 0x2020)?;
        ShowWindow(top, SW_SHOW);
        SetForegroundWindow(top);
    }
    print("text_focus_test: shown\r\n");

    focus(c, edit, "text_focus_test: edit focused\r\n")?;
    focus(c, button, "text_focus_test: button focused\r\n")?;
    focus(c, read_only, "text_focus_test: read-only edit focused\r\n")?;
    focus(c, edit, "text_focus_test: edit focused again\r\n")?;
    // SAFETY: our window.
    c.eq(unsafe { DestroyWindow(top) } as usize, 1)?;
    delay(-2_000_000);
    print("text_focus_test: window gone\r\n");
    Ok(())
}

fn main() -> u32 {
    match run() {
        Ok(()) => {
            print("text_focus_test: ok\r\n");
            0
        }
        Err(id) => id,
    }
}

entry!(main);

/// ` (line L)`: the source line of the failing check.
fn check_line(line: u32) {
    let mut b = *b" (line 0000000000)";
    let mut digits = [0u8; 10];
    let (mut n, mut len) = (line, 0);
    loop {
        digits[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..len {
        b[7 + i] = digits[len - 1 - i];
    }
    b[7 + len] = b')';
    write_file(stdout(), &b[..8 + len]);
}
