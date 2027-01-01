//! The program a remote desktop shows (ROADMAP RS step B3b; scenario
//! `rdp_server`): gala's RDP server starts it as the session's initial
//! program (the RDP-Tcp WinStation's InitialProgram) when a user logs on
//! over RDP, and xtask's RDP client checks what it shows and what it
//! gets. Behaviour as on Windows, where it runs the same way in a Remote
//! Desktop session (mstsc's "Start the following program on connection"
//! or the RDP-Tcp InitialProgram policy).
//!
//! It shows a captioned window whose client area is 400 x 300 at
//! (100, 100) of the screen (AdjustWindowRectEx gives the frame around
//! it), teal (0x008080): the client looks for it at a known place. A
//! framed window, since it must take the keyboard: a window shown is
//! activated, a popup is not on gala's desktop. Given two numbers at the
//! end of its command line (`rdp_test.exe 860 100`) it is a bystander
//! there instead: its client area at that point, shown with
//! SW_SHOWNOACTIVATE, so the foreground stays with the program the
//! keyboard is for (remote_session: galaremote's console window, which
//! the owner answers, starts at about the same time; a click activates
//! rdp_test). Each
//! WM_LBUTTONDOWN marks the point in magenta (10 x 10 from it) and is
//! reported with its client coordinates; each WM_KEYDOWN with its
//! virtual key. It runs until the session ends, so a reconnect finds it
//! as it was, marks included.
//!
//! The report (`rdp_test: ...` lines) goes to C:\Users\Public\rdp_test\
//! rdp_test.log, which the scenario copies to the serial log
//! (`logtee=`), and to standard output when there is one: a program in
//! a remote session has no console the scenario sees.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicI32, Ordering};

type Bool = i32;
type Handle = *mut c_void;
type Hwnd = *mut c_void;
type WndProc = extern "system" fn(Hwnd, u32, usize, isize) -> isize;

#[repr(C)]
struct WndClassExW {
    size: u32,
    style: u32,
    proc_: WndProc,
    class_extra: i32,
    window_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: Handle,
    menu_name: *const u16,
    class_name: *const u16,
    icon_small: Handle,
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
    fn GetLastError() -> u32;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetCurrentProcessId() -> u32;
    fn GetCommandLineW() -> *const u16;
    fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> Bool;
    fn CreateDirectoryW(path: *const u16, sa: *const c_void) -> Bool;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *const c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn FlushFileBuffers(h: Handle) -> Bool;
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn RegisterClassExW(class: *const WndClassExW) -> u16;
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
    fn ShowWindow(hwnd: Hwnd, cmd: i32) -> i32;
    fn UpdateWindow(hwnd: Hwnd) -> i32;
    fn InvalidateRect(hwnd: Hwnd, rect: *const Rect, erase: Bool) -> Bool;
    fn BeginPaint(hwnd: Hwnd, ps: *mut PaintStruct) -> Handle;
    fn EndPaint(hwnd: Hwnd, ps: *const PaintStruct) -> i32;
    fn FillRect(hdc: Handle, rect: *const Rect, brush: Handle) -> i32;
    fn GetMessageW(msg: *mut [u64; 6], hwnd: Hwnd, min: u32, max: u32) -> Bool;
    fn TranslateMessage(msg: *const [u64; 6]) -> Bool;
    fn DispatchMessageW(msg: *const [u64; 6]) -> isize;
    fn GetSystemMetrics(index: i32) -> i32;
    fn AdjustWindowRectEx(rect: *mut Rect, style: u32, menu: Bool, ex: u32) -> Bool;
    fn ClientToScreen(hwnd: Hwnd, point: *mut [i32; 2]) -> Bool;
}

#[link(name = "gdi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateSolidBrush(color: u32) -> Handle;
    fn DeleteObject(object: Handle) -> Bool;
}

/// WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU.
const STYLE: u32 = 0x00c8_0000;
const SW_SHOW: i32 = 5;
const SW_SHOWNOACTIVATE: i32 = 4;
const WM_DESTROY: u32 = 0x0002;
const WM_PAINT: u32 = 0x000f;
const WM_KEYDOWN: u32 = 0x0100;
const WM_LBUTTONDOWN: u32 = 0x0201;
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_SHARE_READ: u32 = 1;
const OPEN_ALWAYS: u32 = 4;
const FILE_APPEND_DATA: u32 = 4;
const INVALID_HANDLE: Handle = usize::MAX as Handle;

/// COLORREF (0x00BBGGRR) of the client area: teal, 0x008080 as RGB.
const TEAL: u32 = 0x0080_8000;
/// Magenta.
const MARK: u32 = 0x00ff_00ff;

/// The last click's client point (x = -1: none yet).
static MARK_X: AtomicI32 = AtomicI32::new(-1);
static MARK_Y: AtomicI32 = AtomicI32::new(-1);
static LOG: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

fn w<const N: usize>(s: &str) -> [u16; N] {
    let mut out = [0u16; N];
    for (o, c) in out.iter_mut().zip(s.encode_utf16()) {
        *o = c;
    }
    out
}

/// A line of at most 160 bytes.
struct Line {
    buf: [u8; 160],
    len: usize,
}

impl core::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// Reports one line to the log file and standard output.
fn report(args: core::fmt::Arguments) {
    let mut line = Line { buf: [0; 160], len: 0 };
    let _ = line.write_fmt(args);
    let _ = line.write_str("\n");
    let text = &line.buf[..line.len];
    let log = LOG.load(Ordering::Relaxed) as Handle;
    if !log.is_null() {
        let mut written = 0;
        // SAFETY: our open file and buffer.
        unsafe {
            WriteFile(log, text.as_ptr(), text.len() as u32, &mut written, core::ptr::null_mut());
            FlushFileBuffers(log);
        }
    }
    if let Ok(s) = core::str::from_utf8(text) {
        ntrt::print(s);
    }
}

macro_rules! report {
    ($($a:tt)*) => { report(format_args!($($a)*)) };
}

extern "system" fn window_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    // SAFETY: user32 and gdi32 calls on our window and its paint DC.
    unsafe {
        match msg {
            WM_PAINT => {
                let mut ps: PaintStruct = core::mem::zeroed();
                let dc = BeginPaint(hwnd, &mut ps);
                let brush = CreateSolidBrush(TEAL);
                let all = Rect { left: 0, top: 0, right: 400, bottom: 300 };
                FillRect(dc, &all, brush);
                DeleteObject(brush);
                let (x, y) = (MARK_X.load(Ordering::Relaxed), MARK_Y.load(Ordering::Relaxed));
                if x >= 0 {
                    let brush = CreateSolidBrush(MARK);
                    let mark = Rect { left: x, top: y, right: x + 10, bottom: y + 10 };
                    FillRect(dc, &mark, brush);
                    DeleteObject(brush);
                }
                EndPaint(hwnd, &ps);
                0
            }
            WM_LBUTTONDOWN => {
                let (x, y) =
                    ((lparam & 0xffff) as i16 as i32, ((lparam >> 16) & 0xffff) as i16 as i32);
                report!("rdp_test: WM_LBUTTONDOWN at ({x}, {y})");
                MARK_X.store(x, Ordering::Relaxed);
                MARK_Y.store(y, Ordering::Relaxed);
                InvalidateRect(hwnd, core::ptr::null(), 0);
                0
            }
            WM_KEYDOWN => {
                report!("rdp_test: WM_KEYDOWN vk 0x{wparam:02x}");
                0
            }
            WM_DESTROY => 0,
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

/// The client area's origin when the command line ends with two numbers
/// (a bystander's window, shown without activating it).
fn origin() -> Option<(i32, i32)> {
    let mut line = [0u8; 256];
    let mut n = 0;
    // SAFETY: kernel32's command line, NUL-terminated.
    unsafe {
        let p = GetCommandLineW();
        while n < line.len() && *p.add(n) != 0 {
            line[n] = u8::try_from(*p.add(n)).unwrap_or(b'?');
            n += 1;
        }
    }
    let text = core::str::from_utf8(&line[..n]).unwrap_or("");
    let mut words = text.split_ascii_whitespace().rev();
    match (words.next().map(str::parse::<i32>), words.next().map(str::parse::<i32>)) {
        (Some(Ok(y)), Some(Ok(x))) => Some((x, y)),
        _ => None,
    }
}

fn main() -> u32 {
    let null = core::ptr::null_mut();
    // SAFETY: plain calls with our names, structures and handles.
    unsafe {
        let dir = w::<64>("C:\\Users\\Public\\rdp_test");
        CreateDirectoryW(dir.as_ptr(), core::ptr::null());
        let path = w::<64>("C:\\Users\\Public\\rdp_test\\rdp_test.log");
        let log = CreateFileW(
            path.as_ptr(),
            FILE_APPEND_DATA | GENERIC_WRITE,
            FILE_SHARE_READ,
            core::ptr::null(),
            OPEN_ALWAYS,
            0,
            null,
        );
        if log != INVALID_HANDLE {
            LOG.store(log as usize, Ordering::Relaxed);
        }
        let mut session = 0;
        ProcessIdToSessionId(GetCurrentProcessId(), &mut session);
        report!(
            "rdp_test: started in session {session}, desktop {}x{}",
            GetSystemMetrics(SM_CXSCREEN),
            GetSystemMetrics(SM_CYSCREEN)
        );
        let class = w::<32>("GalaRdpTest");
        let instance = GetModuleHandleW(core::ptr::null());
        let wc = WndClassExW {
            size: core::mem::size_of::<WndClassExW>() as u32,
            style: 0,
            proc_: window_proc,
            class_extra: 0,
            window_extra: 0,
            instance,
            icon: null,
            cursor: null,
            background: null,
            menu_name: core::ptr::null(),
            class_name: class.as_ptr(),
            icon_small: null,
        };
        if RegisterClassExW(&wc) == 0 {
            report!("rdp_test: RegisterClassExW failed: {}", GetLastError());
            return 1;
        }
        let bystander = origin();
        let (x, y) = bystander.unwrap_or((100, 100));
        let mut r = Rect { left: x, top: y, right: x + 400, bottom: y + 300 };
        AdjustWindowRectEx(&mut r, STYLE, 0, 0);
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            STYLE,
            r.left,
            r.top,
            r.right - r.left,
            r.bottom - r.top,
            null,
            null,
            instance,
            null,
        );
        if hwnd.is_null() {
            report!("rdp_test: CreateWindowExW failed: {}", GetLastError());
            return 1;
        }
        ShowWindow(hwnd, if bystander.is_some() { SW_SHOWNOACTIVATE } else { SW_SHOW });
        UpdateWindow(hwnd);
        let mut origin = [0i32; 2];
        ClientToScreen(hwnd, &mut origin);
        report!(
            "rdp_test: window shown, its client area at ({}, {}), 400x300, teal",
            origin[0],
            origin[1]
        );
        let mut msg = [0u64; 6];
        while GetMessageW(&mut msg, null, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    0
}

ntrt::entry!(main);
