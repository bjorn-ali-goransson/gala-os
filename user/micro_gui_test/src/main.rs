//! What a small program with a window calls of user32 and gdi32, with the
//! results Microsoft's documentation gives for Windows: classes, the order
//! of messages, timers, menus, GDI on a bitmap, controls and the keyboard
//! in a dialog. Prints `micro_gui_test: ok`, or the first line that failed
//! and exits with its number.
//!
//! `micro_gui_test.exe box` shows message boxes for somebody to answer and
//! prints the answers; `micro_gui_test.exe close` waits at the console with
//! a handler for its end, and says what the handler was told.

#![no_std]
#![no_main]

#[path = "../../micro_kernel32/src/compiler.rs"]
mod compiler;

use core::ptr::null;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed};

type H = usize;
type Procedure = unsafe extern "system" fn(H, u32, usize, isize) -> isize;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> H;
    fn WriteFile(h: H, text: *const u8, len: u32, done: *mut u32, ov: usize) -> i32;
    fn ReadFile(h: H, to: *mut u8, len: u32, done: *mut u32, ov: usize) -> i32;
    fn GetCommandLineW() -> *const u16;
    fn GetModuleHandleW(name: *const u16) -> H;
    fn SetConsoleCtrlHandler(f: Option<extern "system" fn(u32) -> i32>, add: i32) -> i32;
    fn GetLastError() -> u32;
    fn ExitProcess(status: u32) -> !;
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn RegisterClassA(class: *const Class) -> u16;
    fn CreateWindowExA(
        ex: u32,
        class: *const u8,
        text: *const u8,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: H,
        id: usize,
        instance: H,
        param: *const u8,
    ) -> H;
    fn DestroyWindow(h: H) -> i32;
    fn ShowWindow(h: H, how: i32) -> i32;
    fn DefWindowProcA(h: H, message: u32, w: usize, l: isize) -> isize;
    fn SendMessageA(h: H, message: u32, w: usize, l: isize) -> isize;
    fn PostMessageA(h: H, message: u32, w: usize, l: isize) -> i32;
    fn PostQuitMessage(code: i32);
    fn GetMessageA(m: *mut Msg, h: H, first: u32, last: u32) -> i32;
    fn DispatchMessageA(m: *const Msg) -> isize;
    fn IsDialogMessageA(h: H, m: *const Msg) -> i32;
    fn SetTimer(h: H, id: usize, ms: u32, f: usize) -> usize;
    fn KillTimer(h: H, id: usize) -> i32;
    fn GetDC(h: H) -> H;
    fn ReleaseDC(h: H, dc: H) -> i32;
    fn SetFocus(h: H) -> H;
    fn GetFocus() -> H;
    fn GetClientRect(h: H, r: *mut Rect) -> i32;
    fn GetWindowLongPtrA(h: H, n: i32) -> isize;
    fn SetWindowLongPtrA(h: H, n: i32, value: isize) -> isize;
    fn EnableWindow(h: H, on: i32) -> i32;
    fn CreateMenu() -> H;
    fn AppendMenuA(menu: H, flags: u32, id: usize, text: *const u8) -> i32;
    fn CheckMenuItem(menu: H, id: u32, flags: u32) -> u32;
    fn EnableMenuItem(menu: H, id: u32, flags: u32) -> i32;
    fn GetMenuItemCount(menu: H) -> i32;
    fn DestroyMenu(menu: H) -> i32;
    fn GetDlgItem(h: H, id: i32) -> H;
    fn GetDlgItemTextA(h: H, id: i32, to: *mut u8, room: i32) -> u32;
    fn SendDlgItemMessageA(h: H, id: i32, message: u32, w: usize, l: isize) -> isize;
    fn CheckDlgButton(h: H, id: i32, check: u32) -> i32;
    fn IsDlgButtonChecked(h: H, id: i32) -> u32;
    fn DefDlgProcA(h: H, message: u32, w: usize, l: isize) -> isize;
    fn MessageBoxA(owner: H, text: *const u8, title: *const u8, kind: u32) -> i32;
    fn IntersectRect(out: *mut Rect, a: *const Rect, b: *const Rect) -> i32;
}

#[link(name = "gdi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateCompatibleDC(dc: H) -> H;
    fn CreateCompatibleBitmap(dc: H, width: i32, height: i32) -> H;
    fn SelectObject(dc: H, object: H) -> H;
    fn DeleteObject(object: H) -> i32;
    fn DeleteDC(dc: H) -> i32;
    fn GetStockObject(n: i32) -> H;
    fn Rectangle(dc: H, left: i32, top: i32, right: i32, bottom: i32) -> i32;
    fn SetPixel(dc: H, x: i32, y: i32, colour: u32) -> u32;
    fn GetPixel(dc: H, x: i32, y: i32) -> u32;
    fn Polyline(dc: H, points: *const [i32; 2], count: i32) -> i32;
    fn BitBlt(
        to: H,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        from: H,
        sx: i32,
        sy: i32,
        operation: u32,
    ) -> i32;
}

#[repr(C)]
struct Class {
    style: u32,
    procedure: Option<Procedure>,
    class_extra: i32,
    window_extra: i32,
    instance: H,
    icon: H,
    cursor: H,
    brush: H,
    menu: *const u8,
    name: *const u8,
}

#[repr(C)]
#[derive(Default)]
struct Msg {
    window: H,
    message: u32,
    w: usize,
    l: isize,
    time: u32,
    at: [i32; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

fn say(text: &[u8]) {
    let mut done = 0;
    // SAFETY: a valid buffer and its length.
    unsafe {
        WriteFile(GetStdHandle(-11i32 as u32), text.as_ptr(), text.len() as u32, &mut done, 0)
    };
}

fn number(n: u32) {
    say(&[100, 10, 1].map(|d| b'0' + (n / d % 10) as u8));
}

/// The program ends at the first thing that is not so: its line.
#[track_caller]
fn expect(ok: bool) {
    if !ok {
        let line = core::panic::Location::caller().line();
        say(b"micro_gui_test: FAILED, line ");
        number(line);
        say(b"\r\n");
        // SAFETY: ends the process.
        unsafe { ExitProcess(line) }
    }
}

const WM_CREATE: u32 = 1;
const WM_DESTROY: u32 = 2;
const WM_SETTEXT: u32 = 0xc;
const WM_GETTEXT: u32 = 0xd;
const WM_CLOSE: u32 = 0x10;
const WM_NCCREATE: u32 = 0x81;
const WM_NCDESTROY: u32 = 0x82;
const WM_KEYDOWN: u32 = 0x100;
const WM_CHAR: u32 = 0x102;
const WM_COMMAND: u32 = 0x111;
const WM_SYSCOMMAND: u32 = 0x112;
const WM_TIMER: u32 = 0x113;
const WM_USER: u32 = 0x400;
const SC_CLOSE: usize = 0xf060;
const CHILD: u32 = 0x5000_0000; // WS_CHILD | WS_VISIBLE
const TABSTOP: u32 = 0x1_0000;
const GROUP: u32 = 0x2_0000;
const BLACK: u32 = 0;
const WHITE: u32 = 0xff_ffff;

/// When each of the messages first came, and how often.
static COUNT: AtomicU32 = AtomicU32::new(0);
static FIRST: [AtomicU32; 0x120] = [const { AtomicU32::new(0) }; 0x120];
static TIMES: [AtomicU32; 0x120] = [const { AtomicU32::new(0) }; 0x120];
/// The last WM_COMMAND.
static COMMAND: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];

fn first(message: u32) -> u32 {
    FIRST[message as usize].load(Relaxed)
}

fn times(message: u32) -> u32 {
    TIMES[message as usize].load(Relaxed)
}

/// The last command, forgotten.
fn command() -> (usize, usize) {
    (COMMAND[0].swap(0, Relaxed), COMMAND[1].swap(0, Relaxed))
}

fn note(message: u32, w: usize, l: isize) {
    let n = COUNT.fetch_add(1, Relaxed) + 1;
    if let (Some(first), Some(times)) = (FIRST.get(message as usize), TIMES.get(message as usize)) {
        let _ = first.compare_exchange(0, n, Relaxed, Relaxed);
        times.fetch_add(1, Relaxed);
    }
    if message == WM_COMMAND {
        COMMAND[0].store(w, Relaxed);
        COMMAND[1].store(l as usize, Relaxed);
    }
}

unsafe extern "system" fn window(h: H, message: u32, w: usize, l: isize) -> isize {
    note(message, w, l);
    match message {
        // What it answers is SendMessage's result.
        WM_USER => (w as isize) * 2 + l,
        // It stays.
        WM_CLOSE => 0,
        // SAFETY: as it came.
        _ => unsafe { DefWindowProcA(h, message, w, l) },
    }
}

/// A DLGPROC: what it has dealt with is over.
unsafe extern "system" fn dialog(h: H, message: u32, w: usize, l: isize) -> isize {
    note(message, w, l);
    if message == WM_USER {
        // SAFETY: DWLP_MSGRESULT of its own window.
        unsafe { SetWindowLongPtrA(h, 0, 77) };
        return 1;
    }
    (message == WM_COMMAND).into()
}

unsafe fn class(name: *const u8, procedure: Procedure, extra: i32) -> u16 {
    unsafe {
        RegisterClassA(&Class {
            style: 0,
            procedure: Some(procedure),
            class_extra: 0,
            window_extra: extra,
            instance: GetModuleHandleW(null()),
            icon: 0,
            cursor: 0,
            brush: 16, // COLOR_BTNFACE + 1
            menu: null(),
            name,
        })
    }
}

unsafe fn create(class: *const u8, text: *const u8, style: u32, r: [i32; 4], to: (H, usize)) -> H {
    let [x, y, width, height] = r;
    unsafe {
        let me = GetModuleHandleW(null());
        CreateWindowExA(0, class, text, style, x, y, width, height, to.0, to.1, me, null())
    }
}

const POPUP: u32 = 0x8000_0000;
const NAME: *const u8 = c"gala test".as_ptr().cast();

unsafe fn windows() {
    unsafe {
        // A class once; a window of no class.
        expect(class(NAME, window, 16) != 0);
        expect(class(NAME, window, 16) == 0 && GetLastError() == 1410);
        let h = create(c"none".as_ptr().cast(), null(), POPUP, [0; 4], (0, 0));
        expect(h == 0 && GetLastError() == 1407);

        let title = c"A title".as_ptr().cast();
        let h = create(NAME, title, POPUP, [16, 32, 320, 160], (0, 0));
        expect(h != 0 && first(WM_NCCREATE) != 0 && first(WM_NCCREATE) < first(WM_CREATE));
        let mut r = Rect::default();
        expect(GetClientRect(h, &mut r) != 0);
        expect(r == Rect { right: 320, bottom: 160, ..Rect::default() });
        expect(GetClientRect(0x1234_5678, &mut r) == 0 && GetLastError() == 1400);

        // Its words, zeros at first; the old one is the answer.
        expect(GetWindowLongPtrA(h, 8) == 0 && SetWindowLongPtrA(h, 8, 5) == 0);
        expect(SetWindowLongPtrA(h, 8, 6) == 5 && GetWindowLongPtrA(h, 8) == 6);

        // Its text, cut to the room there is, always with an end.
        let mut text = [1u8; 16];
        expect(SendMessageA(h, WM_GETTEXT, 16, text.as_mut_ptr() as isize) == 7);
        expect(&text[..9] == b"A title\0\x01");
        expect(SendMessageA(h, WM_GETTEXT, 4, text.as_mut_ptr() as isize) == 3);
        expect(&text[..4] == b"A t\0");

        // Sent messages come at once, posted ones in their order.
        expect(SendMessageA(h, WM_USER, 20, 2) == 42);
        expect(PostMessageA(h, WM_USER + 1, 1, 0) != 0 && PostMessageA(h, WM_USER + 2, 2, 0) != 0);
        let mut m = Msg::default();
        expect(GetMessageA(&mut m, 0, WM_USER, WM_USER + 9) != 0);
        expect((m.window, m.message, m.w) == (h, WM_USER + 1, 1));
        expect(GetMessageA(&mut m, 0, WM_USER, WM_USER + 9) != 0 && m.message == WM_USER + 2);
        expect(PostMessageA(0x1234_5678, WM_USER, 0, 0) == 0 && GetLastError() == 1400);

        // A timer comes again and again until it is killed.
        expect(SetTimer(h, 9, 20, 0) != 0);
        for _ in 0..2 {
            while GetMessageA(&mut m, 0, 0, 0) != 0 && m.message != WM_TIMER {
                DispatchMessageA(&m);
            }
            expect((m.window, m.w, m.l) == (h, 9, 0));
        }
        expect(KillTimer(h, 9) != 0 && KillTimer(h, 9) == 0);

        // Alt+F4 and the X ask the window; what does not close stays.
        SendMessageA(h, WM_SYSCOMMAND, SC_CLOSE, 0);
        expect(times(WM_CLOSE) == 1 && times(WM_DESTROY) == 0);
        expect(DefWindowProcA(h, WM_CLOSE, 0, 0) == 0);
        expect(times(WM_DESTROY) == 1 && first(WM_DESTROY) < first(WM_NCDESTROY));
        expect(DestroyWindow(h) == 0 && GetLastError() == 1400);

        // The end of a loop.
        PostQuitMessage(5);
        expect(GetMessageA(&mut m, 0, 0, 0) == 0 && (m.message, m.w) == (0x12, 5));
    }
}

unsafe fn menus() {
    unsafe {
        let (bar, menu) = (CreateMenu(), CreateMenu());
        expect(bar != 0 && menu != 0 && GetMenuItemCount(menu) == 0);
        expect(AppendMenuA(menu, 0, 100, c"&New".as_ptr().cast()) != 0);
        expect(AppendMenuA(menu, 0x800, 0, null()) != 0); // MF_SEPARATOR
        expect(AppendMenuA(menu, 8, 101, c"E&xit".as_ptr().cast()) != 0); // MF_CHECKED
        expect(AppendMenuA(bar, 0x10, menu, c"&Game".as_ptr().cast()) != 0); // MF_POPUP
        expect(GetMenuItemCount(menu) == 3 && GetMenuItemCount(bar) == 1);
        // Both say how it was before; through the bar, too.
        expect(CheckMenuItem(menu, 100, 8) == 0 && CheckMenuItem(menu, 100, 0) == 8);
        expect(CheckMenuItem(bar, 101, 0) == 8 && CheckMenuItem(menu, 999, 8) == u32::MAX);
        expect(EnableMenuItem(menu, 100, 1) == 0 && EnableMenuItem(menu, 100, 0) == 1);
        expect(EnableMenuItem(menu, 999, 0) == -1);
        expect(DestroyMenu(bar) != 0 && DestroyMenu(bar) == 0);
        expect(GetMenuItemCount(menu) == -1); // it went with the bar
    }
}

unsafe fn drawing() {
    unsafe {
        let mut r = Rect::default();
        let a = Rect { left: 0, top: 0, right: 10, bottom: 10 };
        let b = Rect { left: 5, top: 8, right: 20, bottom: 9 };
        expect(IntersectRect(&mut r, &a, &b) != 0);
        expect(r == Rect { left: 5, top: 8, right: 10, bottom: 9 });
        let b = Rect { left: 10, ..b };
        expect(IntersectRect(&mut r, &a, &b) == 0 && r == Rect::default());

        // A new bitmap is black. The DC's first pen is black, its brush white.
        let dc = CreateCompatibleDC(0);
        let screen = create(NAME, null(), POPUP, [0, 0, 16, 16], (0, 0));
        let of = GetDC(screen);
        let bitmap = CreateCompatibleBitmap(of, 40, 30);
        ReleaseDC(screen, of);
        let old = SelectObject(dc, bitmap);
        expect(dc != 0 && bitmap != 0 && old != 0 && GetPixel(dc, 3, 3) == BLACK);
        // The right and the bottom side are not the rectangle's.
        expect(Rectangle(dc, 2, 2, 12, 10) != 0);
        let at = |x, y| GetPixel(dc, x, y);
        expect(at(2, 2) == BLACK && at(3, 3) == WHITE && at(10, 8) == WHITE);
        expect(at(11, 5) == BLACK && at(5, 9) == BLACK && at(12, 9) == BLACK);
        expect(at(40, 0) == u32::MAX && at(-1, 0) == u32::MAX);
        // Without a pen it is one smaller on both.
        let pen = SelectObject(dc, GetStockObject(8)); // NULL_PEN
        expect(Rectangle(dc, 20, 2, 30, 10) != 0);
        expect(at(20, 2) == WHITE && at(28, 8) == WHITE);
        expect(at(29, 5) == BLACK && at(25, 9) == BLACK);
        // A line leaves out its last point.
        SelectObject(dc, GetStockObject(6)); // WHITE_PEN
        expect(Polyline(dc, [[2, 20], [8, 20]].as_ptr(), 2) != 0);
        expect(at(2, 20) == WHITE && at(7, 20) == WHITE && at(8, 20) == BLACK);
        expect(SetPixel(dc, 0, 29, WHITE) == WHITE && at(0, 29) == WHITE);
        expect(SetPixel(dc, 0, 30, WHITE) == u32::MAX);
        // Onto itself, over what it is copied from.
        expect(BitBlt(dc, 3, 20, 6, 1, dc, 2, 20, 0xcc_0020) != 0); // SRCCOPY
        expect(at(3, 20) == WHITE && at(8, 20) == WHITE && at(9, 20) == BLACK);
        expect(BitBlt(dc, 0, 0, 40, 30, 0, 0, 0, 0x42) != 0 && at(3, 3) == BLACK); // BLACKNESS
        SelectObject(dc, pen);
        expect(SelectObject(dc, old) == bitmap);
        expect(DeleteObject(bitmap) != 0 && DeleteDC(dc) != 0 && DestroyWindow(screen) != 0);
    }
}

unsafe fn controls() {
    const EDIT: i32 = 10;
    const CHECK: i32 = 11;
    const RADIO: [i32; 2] = [12, 13];
    const LIST: i32 = 14;
    const EN_CHANGE: usize = 0x300;
    const NEW: *const u8 = c"gala dialog".as_ptr().cast();
    unsafe {
        // DLGWINDOWEXTRA; DefDlgProc is the class's.
        expect(class(NEW, DefDlgProcA, 30) != 0);
        let h = create(NEW, null(), POPUP, [80, 80, 320, 240], (0, 0));
        expect(h != 0 && SetWindowLongPtrA(h, 8, dialog as *const () as isize) == 0);
        let make = |class: *const u8, text: *const u8, style, y, id: i32| {
            let h = create(class, text, CHILD | style, [16, y, 120, 16], (h, id as usize));
            expect(h != 0);
            h
        };
        let (edits, buttons) = (c"EDIT".as_ptr().cast(), c"Button".as_ptr().cast());
        // ES_AUTOHSCROLL; BS_AUTOCHECKBOX, BS_AUTORADIOBUTTON.
        let edit = make(edits, c"".as_ptr().cast(), TABSTOP | 0x80, 0, EDIT);
        let check = make(buttons, c"&Check".as_ptr().cast(), TABSTOP | 3, 16, CHECK);
        let radio = TABSTOP | 9;
        make(buttons, c"A".as_ptr().cast(), radio | GROUP, 32, RADIO[0]);
        make(buttons, c"B".as_ptr().cast(), 9, 48, RADIO[1]);
        // CBS_DROPDOWNLIST.
        let list = make(c"COMBOBOX".as_ptr().cast(), null(), TABSTOP | GROUP | 3, 64, LIST);
        let ok = make(buttons, c"OK".as_ptr().cast(), TABSTOP | GROUP | 1, 96, 1);
        let cancel = make(buttons, c"Cancel".as_ptr().cast(), TABSTOP, 112, 2);
        expect(GetDlgItem(h, EDIT) == edit && GetDlgItem(h, 99) == 0 && GetLastError() == 1421);
        ShowWindow(h, 5);
        // The answer of a DLGPROC is DWLP_MSGRESULT.
        expect(SendMessageA(h, WM_USER, 0, 0) == 77);

        // Text goes in at the selection's place, and the parent hears of it.
        let send = |message, w, l| SendMessageA(edit, message, w, l);
        let holds = |text: &[u8]| {
            let mut found = [0; 32];
            let n = GetDlgItemTextA(h, EDIT, found.as_mut_ptr(), 32) as usize;
            &found[..n] == text
        };
        command();
        expect(send(WM_SETTEXT, 0, c"hello".as_ptr() as isize) != 0 && holds(b"hello"));
        expect(command() == (EDIT as usize | EN_CHANGE << 16, edit));
        send(0xb1, 1, 3); // EM_SETSEL
        expect(send(0xb0, 0, 0) == 1 | 3 << 16); // EM_GETSEL
        send(WM_CHAR, b'X'.into(), 1);
        expect(holds(b"hXlo") && send(0xb0, 0, 0) == 2 | 2 << 16);
        send(WM_CHAR, 8, 1);
        expect(holds(b"hlo"));
        send(WM_KEYDOWN, 0x23, 1); // End
        send(0xc2, 0, c"!!".as_ptr() as isize); // EM_REPLACESEL
        expect(holds(b"hlo!!"));
        send(WM_KEYDOWN, 0x24, 1); // Home
        send(WM_KEYDOWN, 0x2e, 1); // Delete
        expect(holds(b"lo!!"));
        send(0xc5, 5, 0); // EM_LIMITTEXT
        send(WM_CHAR, b'a'.into(), 1);
        send(WM_CHAR, b'b'.into(), 1);
        expect(holds(b"alo!!"));

        // A click changes an automatic check box, and tells the parent.
        expect(IsDlgButtonChecked(h, CHECK) == 0);
        command();
        SendMessageA(check, 0xf5, 0, 0); // BM_CLICK
        expect(IsDlgButtonChecked(h, CHECK) == 1 && command() == (CHECK as usize, check));
        expect(CheckDlgButton(h, CHECK, 0) != 0 && IsDlgButtonChecked(h, CHECK) == 0);
        expect(command() == (0, 0));
        // One radio button of a group.
        for (one, other) in [(0, 1), (1, 0)] {
            SendDlgItemMessageA(h, RADIO[one], 0xf5, 0, 0);
            expect(IsDlgButtonChecked(h, RADIO[one]) == 1);
            expect(IsDlgButtonChecked(h, RADIO[other]) == 0);
        }

        // A list: nothing chosen at first; a choice by the program is not
        // told, one by the keyboard is.
        let list_send = |message, w, l| SendMessageA(list, message, w, l);
        for (n, text) in [c"one", c"two", c"three"].into_iter().enumerate() {
            expect(list_send(0x143, 0, text.as_ptr() as isize) == n as isize); // CB_ADDSTRING
        }
        expect(list_send(0x146, 0, 0) == 3 && list_send(0x147, 0, 0) == -1); // CB_GETCURSEL
        command();
        expect(list_send(0x14e, 1, 0) == 1 && command() == (0, 0)); // CB_SETCURSEL
        expect(list_send(0x14e, 7, 0) == -1 && list_send(0x147, 0, 0) == -1);

        // The keyboard: Tab goes round, Enter is the default button, Escape
        // is Cancel, whatever button there is.
        let key = |to, code| {
            let m = Msg { window: to, message: WM_KEYDOWN, w: code, l: 1, ..Msg::default() };
            expect(IsDialogMessageA(h, &m) != 0);
        };
        SetFocus(edit);
        expect(GetFocus() == edit);
        key(edit, 9);
        expect(GetFocus() == check);
        SetFocus(cancel);
        key(cancel, 9);
        expect(GetFocus() == edit);
        // All of its text is selected now.
        expect(send(0xb0, 0, 0) == 5 << 16);
        command();
        key(edit, 13);
        expect(command() == (1, ok));
        key(edit, 27);
        expect(command() == (2, cancel));
        // Not a message of the dialog's.
        expect(IsDialogMessageA(h, &Msg { message: WM_KEYDOWN, ..Msg::default() }) == 0);
        // What is disabled is not stopped at.
        expect(EnableWindow(check, 0) == 0 && EnableWindow(check, 0) != 0);
        SetFocus(edit);
        key(edit, 9);
        expect(GetFocus() == GetDlgItem(h, RADIO[1]));
        expect(DestroyWindow(h) != 0 && GetDlgItem(h, EDIT) == 0);
    }
}

/// Somebody answers these; the answers are Windows' for the same keys.
unsafe fn boxes() {
    let text = c"One line that is long enough to go on in the next row of the box.\nTwo";
    // MB_OK, MB_YESNO, MB_OKCANCEL with the second button first.
    for kind in [0, 4, 0x101] {
        // SAFETY: strings that end.
        let n =
            unsafe { MessageBoxA(0, text.as_ptr().cast(), c"A question".as_ptr().cast(), kind) };
        say(b"answer ");
        number(n as u32);
        say(b"\r\n");
    }
}

extern "system" fn closed(event: u32) -> i32 {
    say(b"closed: ");
    number(event);
    1
}

extern "system" fn asked(_: u32) -> i32 {
    say(b"asked first; ");
    0
}

unsafe fn close() -> ! {
    unsafe {
        expect(SetConsoleCtrlHandler(Some(never), 1) != 0);
        expect(SetConsoleCtrlHandler(Some(closed), 1) != 0);
        expect(SetConsoleCtrlHandler(Some(asked), 1) != 0);
        expect(SetConsoleCtrlHandler(Some(never), 0) != 0);
        expect(SetConsoleCtrlHandler(Some(never), 0) == 0 && GetLastError() == 87);
        say(b"waits\r\n");
        let (mut text, mut done) = ([0; 32], 0);
        loop {
            ReadFile(GetStdHandle(-10i32 as u32), text.as_mut_ptr(), 32, &mut done, 0);
        }
    }
}

extern "system" fn never(_: u32) -> i32 {
    say(b"FAILED: a handler that was removed");
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    // SAFETY: Windows' functions with this program's own memory.
    unsafe {
        let line = GetCommandLineW();
        let length = (0..).take_while(|&n| *line.add(n) != 0).count();
        // By the last letter of "box" and "close".
        match (length > 4).then(|| *line.add(length - 1) as u8) {
            Some(b'x') => {
                boxes();
                ExitProcess(0)
            }
            Some(b'e') if *line.add(length - 2) as u8 == b's' => close(),
            _ => {}
        }
        windows();
        menus();
        drawing();
        controls();
        say(b"micro_gui_test: ok\r\n");
        ExitProcess(0)
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(9) }
}
