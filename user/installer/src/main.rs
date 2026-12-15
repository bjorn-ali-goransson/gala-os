//! gala's `installer.exe` (ROADMAP IN step 4; ARCHITECTURE "Installing
//! gala onto a disk"): the graphical installer. One window that lists the
//! machine's disks, asks for the one to install onto, offers a disk with
//! partitions' free space beside erasing it (its partitions kept), has
//! the user type ERASE to confirm an erasure, shows each step of the install as it
//! runs and ends on a done or a failed page. The pages are this crate's
//! library (`installer::Model`); the install is the `setup` library's,
//! the same `gala setup` runs (`setup::install`), on a thread of its own
//! so the window keeps drawing: each report it makes is posted to the
//! window (WM_APP_PROGRESS), then its outcome (WM_APP_FINISHED). Every
//! step, and the disks listed, the confirmation asked and a cancel, is
//! said to the kernel by the library (`setup::win`: the `setup:` log
//! lines and `setup` events).
//!
//! The start menu's "Install gala" runs it with an administrator's token
//! (UAC's prompt), as the raw disks need. It ends with `gala setup`'s
//! exit codes: 0 installed, 4 failed, 6 needs an administrator, 7
//! cancelled.

#![no_std]
#![no_main]

extern crate alloc;

use gala_heap as _;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;

use installer::{Button, Command, How, Key, Model, Page};
use setup::install::{self, Failure, Mode, Progress, State, Step};
use setup::win::Win;

type Bool = i32;
type Handle = *mut c_void;
type Hwnd = *mut c_void;

#[repr(C)]
struct WndClassW {
    style: u32,
    proc_: extern "system" fn(Hwnd, u32, usize, isize) -> isize,
    class_extra: i32,
    window_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: Handle,
    menu_name: *const u16,
    class_name: *const u16,
}

#[repr(C)]
struct Msg {
    hwnd: Hwnd,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: [i32; 2],
    private: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct PaintStruct {
    hdc: Handle,
    erase: i32,
    paint: Rect,
    restore: i32,
    inc_update: i32,
    reserved: [u8; 32],
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn ExitProcess(code: u32) -> !;
    fn CloseHandle(h: Handle) -> Bool;
    fn CreateThread(
        sa: *mut c_void,
        stack: usize,
        start: extern "system" fn(*mut c_void) -> u32,
        param: *mut c_void,
        flags: u32,
        id: *mut u32,
    ) -> Handle;
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn RegisterClassW(class: *const WndClassW) -> u16;
    #[allow(clippy::too_many_arguments)]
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
        menu: Handle,
        instance: Handle,
        param: *mut c_void,
    ) -> Hwnd;
    fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn DestroyWindow(hwnd: Hwnd) -> Bool;
    fn ShowWindow(hwnd: Hwnd, cmd: i32) -> i32;
    fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn PostMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> Bool;
    fn PostQuitMessage(code: i32);
    fn BeginPaint(hwnd: Hwnd, ps: *mut PaintStruct) -> Handle;
    fn EndPaint(hwnd: Hwnd, ps: *const PaintStruct) -> i32;
    fn FillRect(hdc: Handle, rect: *const Rect, brush: Handle) -> i32;
    fn InvalidateRect(hwnd: Hwnd, rect: *const Rect, erase: Bool) -> Bool;
    fn LoadCursorW(instance: Handle, name: *const u16) -> Handle;
}

#[link(name = "gdi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateSolidBrush(color: u32) -> Handle;
    #[allow(clippy::too_many_arguments)]
    fn CreateFontW(
        height: i32,
        width: i32,
        escapement: i32,
        orientation: i32,
        weight: i32,
        italic: u32,
        underline: u32,
        strike: u32,
        charset: u32,
        out_precision: u32,
        clip_precision: u32,
        quality: u32,
        pitch: u32,
        face: *const u16,
    ) -> Handle;
    fn SelectObject(hdc: Handle, object: Handle) -> Handle;
    fn DeleteObject(object: Handle) -> Bool;
    fn SetTextColor(hdc: Handle, color: u32) -> u32;
    fn SetBkMode(hdc: Handle, mode: i32) -> i32;
    fn TextOutW(hdc: Handle, x: i32, y: i32, text: *const u16, n: i32) -> Bool;
    fn GetTextExtentPoint32W(hdc: Handle, text: *const u16, n: i32, size: *mut [i32; 2]) -> Bool;
}

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn __chkstk();
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn strlen(s: *const u8) -> usize;
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

const WM_DESTROY: u32 = 0x0002;
const WM_PAINT: u32 = 0x000f;
const WM_CLOSE: u32 = 0x0010;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_KEYDOWN: u32 = 0x0100;
const WM_CHAR: u32 = 0x0102;
const WM_LBUTTONDOWN: u32 = 0x0201;
/// A report of the install (lparam: a Box<Posted>).
const WM_APP_PROGRESS: u32 = 0x8001;
/// The install ended (lparam: a Box<Result<(), Failure>>).
const WM_APP_FINISHED: u32 = 0x8002;
const VK_BACK: usize = 0x08;
const VK_RETURN: usize = 0x0d;
const VK_ESCAPE: usize = 0x1b;
const VK_UP: usize = 0x26;
const VK_DOWN: usize = 0x28;
const TRANSPARENT: i32 = 1;

// Windows 11's light look (COLORREF: 0x00BBGGRR), as Task Manager's.
const fn rgb(r: u32, g: u32, b: u32) -> u32 {
    r | g << 8 | b << 16
}
const BACKGROUND: u32 = rgb(0xf3, 0xf3, 0xf3);
const CONTENT: u32 = rgb(0xfb, 0xfb, 0xfb);
const TEXT: u32 = rgb(0x1b, 0x1b, 0x1b);
const TEXT_DIM: u32 = rgb(0x5d, 0x5d, 0x5d);
const LINE: u32 = rgb(0xe5, 0xe5, 0xe5);
const ACCENT: u32 = rgb(0x00, 0x5f, 0xb8);
const SELECTED: u32 = rgb(0xcc, 0xe4, 0xf7);
const DISABLED: u32 = rgb(0xc8, 0xc8, 0xc8);
const WHITE: u32 = rgb(0xff, 0xff, 0xff);
const GREEN: u32 = rgb(0x0f, 0x7b, 0x0f);
const RED: u32 = rgb(0xc4, 0x2b, 0x1c);

// The layout (client coordinates; the client is CLIENT_W x CLIENT_H).
const CLIENT_W: i32 = 640;
const CLIENT_H: i32 = 440;
/// Where the window is (the screen checks press its keys and read its
/// pixels there: xtask's INSTALLER_SCREEN).
const WINDOW_X: i32 = 320;
const WINDOW_Y: i32 = 140;
/// shasha's frame: a 1-pixel outline and a 32-row caption.
const FRAME_W: i32 = 2;
const FRAME_H: i32 = 34;
const MARGIN: i32 = 24;
const LIST_Y: i32 = 110;
const DISK_ROW_H: i32 = 44;
const HOW_ROW_H: i32 = 52;
const STEP_ROW_H: i32 = 48;
/// The done and failed pages' mark and words, above the steps (all four
/// fit above the buttons under them; a BIOS machine's five closer
/// together).
const RESULT_Y: i32 = 68;
const BUTTON_W: i32 = 120;
const BUTTON_H: i32 = 32;
const BUTTON_Y: i32 = CLIENT_H - 56;
const PRIMARY_X: i32 = CLIENT_W - MARGIN - BUTTON_W;
const SECONDARY_X: i32 = PRIMARY_X - 12 - BUTTON_W;

/// A report as posted from the install's thread to the window's.
struct Posted {
    step: Step,
    state: State,
    disk: Option<u32>,
    error: u32,
    text: String,
}

struct Fonts {
    title: Handle,
    bold: Handle,
    normal: Handle,
    warning: Handle,
}

struct Ui {
    hwnd: Hwnd,
    model: Model,
    /// The window thread's own platform (its notes: the disks, the
    /// confirmation, a cancel).
    win: Win,
    fonts: Fonts,
    /// What the program ends with once its window is gone.
    exit: u32,
}

struct Global(core::cell::UnsafeCell<Option<Ui>>);
// SAFETY: only the window's thread touches it (the install's thread posts
// messages and owns nothing here).
unsafe impl Sync for Global {}
static UI: Global = Global(core::cell::UnsafeCell::new(None));

fn ui() -> &'static mut Ui {
    // SAFETY: set before the window exists, used by its thread only, never
    // re-entered while borrowed (the window procedure takes it once per
    // message and calls nothing that dispatches messages to it).
    match unsafe { (*UI.0.get()).as_mut() } {
        Some(u) => u,
        // SAFETY: ends the process.
        None => unsafe { ExitProcess(0xdead) },
    }
}

fn wide(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

fn font(height: i32, weight: i32) -> Handle {
    let face = wide("Segoe UI");
    // SAFETY: a valid face name.
    unsafe { CreateFontW(height, 0, 0, 0, weight, 0, 0, 0, 0, 0, 0, 0, 0, face.as_ptr()) }
}

/// Says a step that is not the install's (the library's `note`).
fn note(u: &mut Ui, step: Step, disk: Option<u32>, text: &str) {
    install::note(&mut u.win, step, disk, text, &mut |_| {});
}

struct Dc(Handle);

impl Dc {
    fn fill(&self, x: i32, y: i32, w: i32, h: i32, color: u32) {
        let r = Rect { left: x, top: y, right: x + w, bottom: y + h };
        // SAFETY: a brush made and freed here.
        unsafe {
            let b = CreateSolidBrush(color);
            FillRect(self.0, &r, b);
            DeleteObject(b);
        }
    }

    fn frame(&self, x: i32, y: i32, w: i32, h: i32, color: u32) {
        self.fill(x, y, w, 1, color);
        self.fill(x, y + h - 1, w, 1, color);
        self.fill(x, y, 1, h, color);
        self.fill(x + w - 1, y, 1, h, color);
    }

    fn width(&self, t: &[u16]) -> i32 {
        let mut size = [0i32; 2];
        // SAFETY: our DC and text with its length.
        unsafe { GetTextExtentPoint32W(self.0, t.as_ptr(), t.len() as i32, &mut size) };
        size[0]
    }

    /// `text` from (x, y), cut with "..." to `max` pixels.
    fn text(&self, x: i32, y: i32, max: i32, text: &str, font: Handle, color: u32) {
        // SAFETY: plain calls on our DC.
        unsafe {
            SelectObject(self.0, font);
            SetTextColor(self.0, color);
        }
        let mut t: Vec<u16> = text.encode_utf16().collect();
        if self.width(&t) > max {
            let dots: [u16; 3] = [46, 46, 46];
            while !t.is_empty() && self.width(&t) + self.width(&dots) > max {
                t.pop();
            }
            t.extend_from_slice(&dots);
        }
        // SAFETY: our DC and text with its length.
        unsafe { TextOutW(self.0, x, y, t.as_ptr(), t.len() as i32) };
    }

    /// `text` centred in the box (x, y, w, h).
    fn centred(&self, (x, y, w, h): (i32, i32, i32, i32), text: &str, font: Handle, color: u32) {
        // SAFETY: a plain call on our DC.
        unsafe { SelectObject(self.0, font) };
        let t: Vec<u16> = text.encode_utf16().collect();
        let tw = self.width(&t);
        self.text(x + (w - tw).max(0) / 2, y + (h - 18) / 2, w, text, font, color);
    }
}

fn paint(u: &Ui, dc: &Dc) {
    let m = &u.model;
    let f = &u.fonts;
    dc.fill(0, 0, CLIENT_W, CLIENT_H, CONTENT);
    dc.fill(0, BUTTON_Y - 16, CLIENT_W, CLIENT_H - BUTTON_Y + 16, BACKGROUND);
    dc.fill(0, BUTTON_Y - 17, CLIENT_W, 1, LINE);
    dc.text(MARGIN, 20, CLIENT_W - 2 * MARGIN, "Install gala", f.title, TEXT);
    let width = CLIENT_W - 2 * MARGIN;
    match m.page {
        Page::Disks => {
            dc.text(
                MARGIN,
                60,
                width,
                "Choose the disk to install gala onto: all of it, or its free space.",
                f.normal,
                TEXT_DIM,
            );
            for (i, d) in m.disks.iter().enumerate() {
                let y = LIST_Y + DISK_ROW_H * i as i32;
                if y + DISK_ROW_H > BUTTON_Y - 16 {
                    break;
                }
                let chosen = m.selected == Some(i);
                if chosen {
                    dc.fill(MARGIN, y, width, DISK_ROW_H - 4, SELECTED);
                    dc.fill(MARGIN, y + 8, 3, DISK_ROW_H - 20, ACCENT);
                }
                let color = if d.offered() { TEXT } else { TEXT_DIM };
                let name = alloc::format!("Disk {}", d.n);
                dc.text(MARGIN + 16, y + 3, width - 32, &name, f.bold, color);
                let what = alloc::format!("{} - {}", d.size_and_model(), d.contents());
                dc.text(MARGIN + 16, y + 21, width - 32, &what, f.normal, TEXT_DIM);
            }
        }
        Page::How => {
            if let Some(d) = m.chosen() {
                let line = alloc::format!(
                    "Disk {} ({}) has {}. How should gala go onto it?",
                    d.n,
                    d.size_and_model(),
                    d.contents()
                );
                dc.text(MARGIN, 60, width, &line, f.normal, TEXT_DIM);
            }
            let free_words = match &m.free {
                Some(Ok(plan)) => plan.text(),
                Some(Err(why)) => alloc::format!("Not offered: {why}"),
                None => String::new(),
            };
            let rows = [
                (How::FreeSpace, "Install into free space", free_words.as_str(), m.free_ok()),
                (
                    How::Erase,
                    "Erase the disk",
                    "Everything on it is lost: an EFI system partition and gala's C: over all of it.",
                    true,
                ),
            ];
            for (i, (how, title, words, offered)) in rows.iter().enumerate() {
                let y = LIST_Y + HOW_ROW_H * i as i32;
                if m.how == *how {
                    dc.fill(MARGIN, y, width, HOW_ROW_H - 6, SELECTED);
                    dc.fill(MARGIN, y + 8, 3, HOW_ROW_H - 22, ACCENT);
                }
                let color = if *offered { TEXT } else { TEXT_DIM };
                dc.text(MARGIN + 16, y + 3, width - 32, title, f.bold, color);
                dc.text(MARGIN + 16, y + 21, width - 32, words, f.normal, TEXT_DIM);
            }
        }
        Page::Confirm => {
            if let Some(d) = m.chosen() {
                dc.fill(MARGIN, 76, 4, 36, RED);
                let line = alloc::format!(
                    "Everything on disk {} ({}) will be erased, all of it.",
                    d.n,
                    d.size_and_model()
                );
                dc.text(MARGIN + 14, 76, width - 14, &line, f.warning, RED);
                dc.text(
                    MARGIN + 14,
                    96,
                    width - 14,
                    "gala then boots from it: an EFI system partition and gala's C:.",
                    f.normal,
                    TEXT_DIM,
                );
            }
            let prompt = alloc::format!("Type {} to confirm:", installer::CONFIRM_WORD);
            dc.text(MARGIN, 140, width, &prompt, f.normal, TEXT);
            dc.fill(MARGIN, 164, 300, 36, WHITE);
            dc.frame(MARGIN, 164, 300, 36, if m.confirmed() { ACCENT } else { DISABLED });
            dc.fill(MARGIN, 198, 300, 2, ACCENT);
            let mut shown = m.typed.clone();
            shown.push('_');
            dc.text(MARGIN + 10, 172, 280, &shown, f.bold, TEXT);
        }
        Page::Progress | Page::Done | Page::Failed => {
            let top = if m.page == Page::Progress {
                dc.text(
                    MARGIN,
                    60,
                    width,
                    "Installing: do not turn the machine off.",
                    f.normal,
                    TEXT_DIM,
                );
                LIST_Y
            } else {
                let (mark, head) = if m.page == Page::Done {
                    (GREEN, "gala is installed")
                } else {
                    (RED, "The install failed")
                };
                dc.fill(MARGIN, RESULT_Y, 40, 40, mark);
                dc.text(MARGIN + 56, RESULT_Y - 2, width - 56, head, f.warning, TEXT);
                dc.text(MARGIN + 56, RESULT_Y + 20, width - 56, &m.outcome, f.normal, TEXT_DIM);
                if m.page == Page::Done {
                    let next = "Remove the installation medium and restart: the machine boots gala from the disk.";
                    dc.text(MARGIN + 56, RESULT_Y + 40, width - 56, next, f.normal, TEXT_DIM);
                }
                RESULT_Y + 72
            };
            // The rows closer together when they would not fit above the
            // buttons (a BIOS machine's five steps on the done page).
            let rows = m.steps.len().max(1) as i32;
            let row_h = STEP_ROW_H.min((BUTTON_Y - 16 - top) / rows).max(40);
            for (i, v) in m.steps.iter().enumerate() {
                let y = top + row_h * i as i32;
                if y + row_h > BUTTON_Y - 16 {
                    break;
                }
                let color = match v.state {
                    None => DISABLED,
                    Some(State::Started | State::Noted) => ACCENT,
                    Some(State::Done) => GREEN,
                    Some(State::Failed) => RED,
                };
                dc.fill(MARGIN, y + 4, 14, 14, color);
                dc.text(MARGIN + 28, y, width - 28, v.step.title(), f.bold, TEXT);
                dc.text(MARGIN + 28, y + 19, width - 28, &v.text, f.normal, TEXT_DIM);
            }
        }
    }
    let (primary, secondary) = m.buttons();
    if let Some(label) = primary {
        let color = if m.primary_enabled() { ACCENT } else { DISABLED };
        dc.fill(PRIMARY_X, BUTTON_Y, BUTTON_W, BUTTON_H, color);
        dc.centred((PRIMARY_X, BUTTON_Y, BUTTON_W, BUTTON_H), label, f.normal, WHITE);
    }
    if let Some(label) = secondary {
        dc.fill(SECONDARY_X, BUTTON_Y, BUTTON_W, BUTTON_H, WHITE);
        dc.frame(SECONDARY_X, BUTTON_Y, BUTTON_W, BUTTON_H, DISABLED);
        dc.centred((SECONDARY_X, BUTTON_Y, BUTTON_W, BUTTON_H), label, f.normal, TEXT);
    }
}

/// The button at (x, y), if the page has one there.
fn button_at(m: &Model, x: i32, y: i32) -> Option<Button> {
    if !(BUTTON_Y..BUTTON_Y + BUTTON_H).contains(&y) {
        return None;
    }
    let (primary, secondary) = m.buttons();
    if primary.is_some() && (PRIMARY_X..PRIMARY_X + BUTTON_W).contains(&x) {
        return Some(Button::Primary);
    }
    if secondary.is_some() && (SECONDARY_X..SECONDARY_X + BUTTON_W).contains(&x) {
        return Some(Button::Secondary);
    }
    None
}

/// Does what the model answered.
fn command(u: &mut Ui, c: Command) {
    match c {
        Command::Redraw => {}
        Command::Choose(n) => {
            if let Some(d) = u.model.chosen() {
                let erase = install::confirm_text(d, Mode::Erase);
                let text = match &u.model.free {
                    Some(Ok(_)) => alloc::format!(
                        "{erase}; or {}",
                        install::confirm_text(d, Mode::FreeSpace(None))
                    ),
                    Some(Err(why)) => alloc::format!("{erase}; not into its free space: {why}"),
                    None => erase,
                };
                note(u, Step::Confirm, Some(n), &text);
            }
        }
        Command::Confirm(n) => {
            if let Some(d) = u.model.chosen() {
                let text = install::confirm_text(d, Mode::Erase);
                note(u, Step::Confirm, Some(n), &text);
            }
        }
        Command::Install(n, mode) => start_install(u, n, mode),
        Command::Cancel => {
            note(u, Step::Cancelled, None, "cancelled: nothing was written");
            end(u, Model::cancelled());
        }
        Command::Exit(code) => end(u, code),
    }
}

fn end(u: &mut Ui, code: u32) {
    u.exit = code;
    // SAFETY: our window.
    unsafe { DestroyWindow(u.hwnd) };
}

/// The install's thread: what it is given.
struct Job {
    hwnd: Hwnd,
    disk: u32,
    mode: Mode,
}

fn post(hwnd: Hwnd, msg: u32, boxed: *mut c_void) -> bool {
    // SAFETY: a plain call; the window owns the box once it is posted.
    unsafe { PostMessageW(hwnd, msg, 0, boxed as isize) != 0 }
}

extern "system" fn install_thread(param: *mut c_void) -> u32 {
    // SAFETY: start_install's Box<Job>, handed over once.
    let job = unsafe { Box::from_raw(param.cast::<Job>()) };
    let hwnd = job.hwnd;
    let mut win = Win::default();
    let mut front = |p: &Progress<'_>| {
        let posted = Box::new(Posted {
            step: p.step,
            state: p.state,
            disk: p.disk,
            error: p.error,
            text: String::from(p.text),
        });
        let raw = Box::into_raw(posted);
        if !post(hwnd, WM_APP_PROGRESS, raw.cast()) {
            // SAFETY: not posted: still ours.
            drop(unsafe { Box::from_raw(raw) });
        }
    };
    let result = install::read_release(&mut win, install::DEFAULT_RELEASE, &mut front)
        .and_then(|tar| install::install(&mut win, job.disk, &tar, job.mode, &mut front))
        .map(|_| ());
    let raw = Box::into_raw(Box::new(result));
    if !post(hwnd, WM_APP_FINISHED, raw.cast()) {
        // SAFETY: not posted: still ours.
        drop(unsafe { Box::from_raw(raw) });
    }
    0
}

fn start_install(u: &mut Ui, disk: u32, mode: Mode) {
    let job = Box::into_raw(Box::new(Job { hwnd: u.hwnd, disk, mode }));
    // SAFETY: the thread takes the box; on failure it is still ours.
    let thread = unsafe {
        CreateThread(core::ptr::null_mut(), 0, install_thread, job.cast(), 0, core::ptr::null_mut())
    };
    if thread.is_null() {
        // SAFETY: the thread did not start: the box is still ours.
        drop(unsafe { Box::from_raw(job) });
        u.model.finished(Err(Failure {
            step: Step::Release,
            exit: install::EXIT_FAILED,
            error: 0,
            message: String::from("the install could not start (no thread)"),
        }));
    } else {
        // SAFETY: a handle we do not need.
        unsafe { CloseHandle(thread) };
    }
}

fn redraw(hwnd: Hwnd) {
    // SAFETY: our window.
    unsafe { InvalidateRect(hwnd, core::ptr::null(), 0) };
}

extern "system" fn window_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            // SAFETY: a paint structure for our window.
            let mut ps: PaintStruct = unsafe { core::mem::zeroed() };
            // SAFETY: our window.
            let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
            // SAFETY: our DC.
            unsafe { SetBkMode(hdc, TRANSPARENT) };
            paint(ui(), &Dc(hdc));
            // SAFETY: the paint structure BeginPaint filled.
            unsafe { EndPaint(hwnd, &ps) };
            0
        }
        WM_KEYDOWN => {
            let key = match wparam {
                VK_UP => Some(Key::Up),
                VK_DOWN => Some(Key::Down),
                VK_RETURN => Some(Key::Enter),
                VK_ESCAPE => Some(Key::Escape),
                VK_BACK => Some(Key::Backspace),
                _ => None,
            };
            if let Some(key) = key {
                let u = ui();
                let c = u.model.key(key);
                command(u, c);
                redraw(hwnd);
            }
            0
        }
        WM_CHAR => {
            if let Some(c) = char::from_u32(wparam as u32).filter(|c| !c.is_control()) {
                let u = ui();
                let c = u.model.key(Key::Char(c));
                command(u, c);
                redraw(hwnd);
            }
            0
        }
        WM_LBUTTONDOWN => {
            let (x, y) = ((lparam & 0xffff) as i16 as i32, ((lparam >> 16) & 0xffff) as i16 as i32);
            let u = ui();
            if let Some(b) = button_at(&u.model, x, y) {
                let c = u.model.press(b);
                command(u, c);
            } else if u.model.page == Page::Disks && y >= LIST_Y {
                let i = ((y - LIST_Y) / DISK_ROW_H) as usize;
                if u.model.disks.get(i).is_some_and(|d| d.offered()) {
                    u.model.selected = Some(i);
                }
            } else if u.model.page == Page::How && y >= LIST_Y {
                match (y - LIST_Y) / HOW_ROW_H {
                    0 if u.model.free_ok() => u.model.how = How::FreeSpace,
                    1 => u.model.how = How::Erase,
                    _ => {}
                }
            }
            redraw(hwnd);
            0
        }
        WM_APP_PROGRESS => {
            // SAFETY: install_thread's Box<Posted>, posted once.
            let p = unsafe { Box::from_raw(lparam as *mut Posted) };
            let progress = Progress {
                step: p.step,
                state: p.state,
                disk: p.disk,
                error: p.error,
                text: &p.text,
            };
            ui().model.progress(&progress);
            redraw(hwnd);
            0
        }
        WM_APP_FINISHED => {
            // SAFETY: install_thread's Box<Result>, posted once.
            let result = unsafe { Box::from_raw(lparam as *mut Result<(), Failure>) };
            ui().model.finished(*result);
            redraw(hwnd);
            0
        }
        WM_CLOSE => {
            let u = ui();
            let c = match u.model.page {
                // The install cannot be stopped halfway: the disk would be
                // neither what it was nor gala's.
                Page::Progress => Command::Redraw,
                Page::Disks | Page::How | Page::Confirm => Command::Cancel,
                Page::Done | Page::Failed => Command::Exit(u.model.exit),
            };
            command(u, c);
            0
        }
        WM_DESTROY => {
            // SAFETY: a plain call.
            unsafe { PostQuitMessage(0) };
            0
        }
        // SAFETY: the default handling of our window's other messages.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let mut win = Win::default();
    // The disks first: the window opens on them.
    let (disks, trouble) = match setup::disks::list(&mut win) {
        Ok(d) => (d, None),
        Err(_) => (
            Vec::new(),
            Some((String::from("the disks need an administrator"), install::EXIT_ADMIN)),
        ),
    };
    for d in &disks {
        install::note(&mut win, Step::Disks, Some(d.n), &d.line(), &mut |_| {});
    }
    let model = Model::new(disks, trouble);
    if model.page == Page::Failed {
        install::note(&mut win, Step::Disks, None, &model.outcome, &mut |_| {});
    }
    // SAFETY: the window does not exist yet: nothing else touches UI.
    unsafe {
        *UI.0.get() = Some(Ui {
            hwnd: core::ptr::null_mut(),
            model,
            win,
            fonts: Fonts {
                title: font(-24, 600),
                bold: font(-14, 600),
                normal: font(-13, 400),
                warning: font(-15, 600),
            },
            exit: 0,
        });
    }
    let class = wide("GalaInstallerWindow");
    let title = wide("Install gala");
    let wc = WndClassW {
        style: 0,
        proc_: window_proc,
        class_extra: 0,
        window_extra: 0,
        instance: core::ptr::null_mut(),
        icon: core::ptr::null_mut(),
        // SAFETY: the stock arrow (IDC_ARROW).
        cursor: unsafe { LoadCursorW(core::ptr::null_mut(), 32512 as *const u16) },
        background: core::ptr::null_mut(),
        menu_name: core::ptr::null(),
        class_name: class.as_ptr(),
    };
    let null = core::ptr::null_mut();
    // SAFETY: a valid class and strings; the message loop.
    unsafe {
        RegisterClassW(&wc);
        // WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX: a
        // dialog's frame at a fixed place (the screen checks press keys
        // and read pixels in it).
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            0x00ca_0000,
            WINDOW_X,
            WINDOW_Y,
            CLIENT_W + FRAME_W,
            CLIENT_H + FRAME_H,
            null,
            null,
            null,
            null,
        );
        if hwnd.is_null() {
            ExitProcess(install::EXIT_FAILED);
        }
        ui().hwnd = hwnd;
        ShowWindow(hwnd, 5);
        let mut msg: Msg = core::mem::zeroed();
        while GetMessageW(&mut msg, core::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        ExitProcess(ui().exit)
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process (no console to say it on: the kernel logs
    // the exit status).
    unsafe { ExitProcess(0xdead) }
}
