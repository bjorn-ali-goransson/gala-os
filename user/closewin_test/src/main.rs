//! Asking another program's window to close, as a user clicking its
//! close button does, with the results Windows gives (measured on a
//! Windows 11 machine; WINWORD.EXE opened on a template and sent this
//! same WM_CLOSE exits with 0):
//!
//! - A program finds another's windows with nothing but its process id:
//!   EnumWindows lists every top-level window of the desktop, and
//!   GetWindowThreadProcessId says whose each one is. A window of
//!   another process is found this way as readily as one of its own.
//! - PostMessageW(WM_CLOSE) across processes returns TRUE, and the
//!   program it reaches closes itself: DefWindowProcW destroys the
//!   window, WM_DESTROY calls PostQuitMessage, the message loop ends and
//!   the process exits with the code its own code chose. The close is
//!   the program's orderly exit, not a kill: the exit code is the
//!   program's own (5 here), not the sender's doing.
//! - Afterwards the window is gone: IsWindow is FALSE and EnumWindows no
//!   longer lists it.
//! - A posted close is a request and not an order. A program whose
//!   window procedure answers WM_CLOSE itself and does not destroy the
//!   window stays up: PostMessageW still returns TRUE, and the process
//!   is still running afterwards. (This is what Office's first-run
//!   wizard does to a close, and why a test that asks a program to close
//!   must check that it ended.)
//!
//! The test is its own subject: it spawns itself with one argument,
//! `child` (a window whose WM_DESTROY asks to quit with 5) or `deaf` (a
//! window that swallows WM_CLOSE). Each waits for its window to be
//! listed before it asks anything about it, so what the answers are
//! about is a fact and not a guess about timing; a child that never
//! shows one ends the test at xtask's run-time limit rather than on a
//! clock of its own.
//!
//! Prints `closewin_test: ok`, or `closewin_test: check N (line L)
//! failed, error E` and exits with N.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

type Bool = i32;
type Handle = *mut c_void;
type Hwnd = *mut c_void;

#[repr(C)]
struct StartupInfo {
    cb: u32,
    rest: [u8; 100],
}

#[repr(C)]
struct ProcessInformation {
    process: Handle,
    thread: Handle,
    process_id: u32,
    thread_id: u32,
}

#[repr(C)]
struct WndClassW {
    style: u32,
    proc_: extern "system" fn(Hwnd, u32, usize, isize) -> isize,
    cls_extra: i32,
    wnd_extra: i32,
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
    pt_x: i32,
    pt_y: i32,
    private: u32,
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn GetCommandLineW() -> *const u16;
    fn GetModuleFileNameW(module: Handle, name: *mut u16, len: u32) -> u32;
    fn GetCurrentProcessId() -> u32;
    fn GetLastError() -> u32;
    fn SetLastError(code: u32);
    fn Sleep(ms: u32);
    fn GetTickCount() -> u32;
    #[allow(clippy::too_many_arguments)]
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *const c_void,
        thread_attributes: *const c_void,
        inherit: Bool,
        flags: u32,
        environment: *const c_void,
        directory: *const u16,
        startup: *const StartupInfo,
        info: *mut ProcessInformation,
    ) -> Bool;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetExitCodeProcess(h: Handle, code: *mut u32) -> Bool;
    fn TerminateProcess(h: Handle, code: u32) -> Bool;
    fn CloseHandle(h: Handle) -> Bool;
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn RegisterClassW(class: *const WndClassW) -> u16;
    #[allow(clippy::too_many_arguments)]
    fn CreateWindowExW(
        ex_style: u32,
        class_name: *const u16,
        window_name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: Hwnd,
        menu: Handle,
        instance: Handle,
        param: *const c_void,
    ) -> Hwnd;
    fn ShowWindow(hwnd: Hwnd, how: i32) -> Bool;
    fn UpdateWindow(hwnd: Hwnd) -> Bool;
    fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> Bool;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn PostQuitMessage(code: i32);
    fn PostMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> Bool;
    fn EnumWindows(proc_: extern "system" fn(Hwnd, isize) -> Bool, param: isize) -> Bool;
    fn GetWindowThreadProcessId(hwnd: Hwnd, pid: *mut u32) -> u32;
    fn IsWindowVisible(hwnd: Hwnd) -> Bool;
    fn IsWindow(hwnd: Hwnd) -> Bool;
}

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn __chkstk();
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

/// The C++ exception personality the linker wants for a build with
/// unwinding tables; nothing here throws.
#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

const STD_OUTPUT: u32 = 0xffff_fff5;
const WM_CLOSE: u32 = 0x0010;
const WM_SYSKEYDOWN: u32 = 0x0104;
const WM_SYSCOMMAND: u32 = 0x0112;
const SC_CLOSE: usize = 0xf060;
const VK_F4: u8 = 0x73;
const WM_DESTROY: u32 = 0x0002;
const WS_OVERLAPPEDWINDOW: u32 = 0x00cf_0000;
const SW_SHOW: i32 = 5;
const WAIT_TIMEOUT: u32 = 0x102;
const SENTINEL: u32 = 12345;
/// What the child's own WM_DESTROY asks to quit with, so the parent can
/// tell the program's orderly exit from anything that ended it.
const CHILD_EXIT: u32 = 5;

/// Checks run so far, which is also what a failure exits with.
static CHECK: AtomicU32 = AtomicU32::new(0);
/// Whether this process (a `deaf` child) has been asked to close.
static ASKED: AtomicU32 = AtomicU32::new(0);
/// Whether this process is the `altf4` window (below), whose procedure
/// says what each of the three messages was.
static ALTF4: AtomicU32 = AtomicU32::new(0);
static SAW_KEY: AtomicU32 = AtomicU32::new(0);
static SAW_SYSCOMMAND: AtomicU32 = AtomicU32::new(0);
static SAW_CLOSE: AtomicU32 = AtomicU32::new(0);

fn out(text: &[u8]) {
    let mut written = 0u32;
    // SAFETY: a write of `text`'s own bytes to the standard output.
    unsafe {
        WriteFile(
            GetStdHandle(STD_OUTPUT),
            text.as_ptr(),
            text.len() as u32,
            &raw mut written,
            core::ptr::null_mut(),
        );
    }
}

/// `closewin_test: ` and a line.
fn say(text: &[u8]) {
    let mut line = [0u8; 160];
    let head = b"closewin_test: ";
    let n = (head.len() + text.len()).min(line.len() - 1);
    line[..head.len()].copy_from_slice(head);
    let body = text.len().min(line.len() - 1 - head.len());
    line[head.len()..head.len() + body].copy_from_slice(&text[..body]);
    line[n] = b'\n';
    out(&line[..n + 1]);
}

/// A number into `buf`, its length back.
fn number(buf: &mut [u8], mut n: u32) -> usize {
    let mut digits = [0u8; 10];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 || at == 0 {
            break;
        }
    }
    let len = digits.len() - at;
    buf[..len].copy_from_slice(&digits[at..]);
    len
}

/// Fails check `line`'s check: says which it was and ends with its
/// number, as every test program here does.
fn failed(line: u32) -> ! {
    let n = CHECK.load(Ordering::SeqCst);
    // SAFETY: reads this thread's last error code.
    let error = unsafe { GetLastError() };
    let mut text = [0u8; 96];
    let mut at = 0;
    let head = b"check ";
    text[at..at + head.len()].copy_from_slice(head);
    at += head.len();
    at += number(&mut text[at..], n);
    text[at..at + 7].copy_from_slice(b" (line ");
    at += 7;
    at += number(&mut text[at..], line);
    text[at..at + 16].copy_from_slice(b") failed, error ");
    at += 16;
    at += number(&mut text[at..], error);
    say(&text[..at]);
    // SAFETY: ends the process with the failing check's number.
    unsafe { ExitProcess(n) }
}

macro_rules! check {
    ($cond:expr) => {{
        CHECK.fetch_add(1, Ordering::SeqCst);
        if !$cond {
            failed(line!());
        }
    }};
}

extern "system" fn window_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    // The `altf4` window says what the desktop's Alt+F4 brought it, in
    // the order it arrived: the key first, as a program sees it on
    // Windows, then the close the system posts.
    if ALTF4.load(Ordering::SeqCst) != 0 {
        if msg == WM_SYSKEYDOWN && wparam == VK_F4 as usize {
            say(b"closewin_test: the window has the key (WM_SYSKEYDOWN F4)\r\n");
            SAW_KEY.store(1, Ordering::SeqCst);
        }
        if msg == WM_SYSCOMMAND && wparam & 0xfff0 == SC_CLOSE {
            say(b"closewin_test: and the close the system posts (WM_SYSCOMMAND SC_CLOSE)\r\n");
            SAW_SYSCOMMAND.store(1, Ordering::SeqCst);
        }
        if msg == WM_CLOSE {
            say(b"closewin_test: which DefWindowProcW turns into WM_CLOSE\r\n");
            SAW_CLOSE.store(1, Ordering::SeqCst);
        }
    }
    if msg == WM_CLOSE && ASKED.load(Ordering::SeqCst) != 0 {
        // The `deaf` child: it answers the close itself and leaves its
        // window standing, as a program with a dialog box open does.
        ASKED.store(2, Ordering::SeqCst);
        return 0;
    }
    if msg == WM_DESTROY {
        // SAFETY: ends this thread's message loop with our own code.
        unsafe { PostQuitMessage(CHILD_EXIT as i32) };
        return 0;
    }
    // SAFETY: the system's default handling, which destroys the window
    // on WM_CLOSE.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// A child: a top-level window and a message loop. `deaf` swallows the
/// close instead of letting DefWindowProcW destroy the window.
fn child(deaf: bool) -> ! {
    if deaf {
        ASKED.store(1, Ordering::SeqCst);
    }
    let class: [u16; 17] = [
        b'c' as u16,
        b'l' as u16,
        b'o' as u16,
        b's' as u16,
        b'e' as u16,
        b'w' as u16,
        b'i' as u16,
        b'n' as u16,
        b'_' as u16,
        b't' as u16,
        b'e' as u16,
        b's' as u16,
        b't' as u16,
        b'_' as u16,
        b'w' as u16,
        b'n' as u16,
        0,
    ];
    let title: [u16; 10] = [
        b'c' as u16,
        b'l' as u16,
        b'o' as u16,
        b's' as u16,
        b'e' as u16,
        b'w' as u16,
        b'i' as u16,
        b'n' as u16,
        0,
        0,
    ];
    let wc = WndClassW {
        style: 0,
        proc_: window_proc,
        cls_extra: 0,
        wnd_extra: 0,
        instance: core::ptr::null_mut(),
        icon: core::ptr::null_mut(),
        cursor: core::ptr::null_mut(),
        background: core::ptr::null_mut(),
        menu_name: core::ptr::null(),
        class_name: class.as_ptr(),
    };
    // SAFETY: the class and window this process owns, then its own pump.
    unsafe {
        if RegisterClassW(&raw const wc) == 0 {
            ExitProcess(101);
        }
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            80,
            80,
            320,
            240,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null(),
        );
        if hwnd.is_null() {
            ExitProcess(102);
        }
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        if ALTF4.load(Ordering::SeqCst) != 0 {
            // The line the scenario's screen check waits for before it
            // presses the keys: a window that is up and has the focus.
            say(b"closewin_test: the window is up, waiting for Alt+F4\r\n");
        }
        let mut msg: Msg = core::mem::zeroed();
        loop {
            let got = GetMessageW(&raw mut msg, core::ptr::null_mut(), 0, 0);
            if got <= 0 {
                if ALTF4.load(Ordering::SeqCst) != 0 {
                    // All three, in that order, are what Alt+F4 is: the
                    // key the program sees, the close the system posts
                    // and the WM_CLOSE DefWindowProcW makes of it.
                    let all = SAW_KEY.load(Ordering::SeqCst) != 0
                        && SAW_SYSCOMMAND.load(Ordering::SeqCst) != 0
                        && SAW_CLOSE.load(Ordering::SeqCst) != 0;
                    if all {
                        say(b"closewin_test: ok\r\n");
                        ExitProcess(0);
                    }
                    say(b"closewin_test: Alt+F4 left one of the three out\r\n");
                    ExitProcess(6);
                }
                // 0 is WM_QUIT: the code PostQuitMessage was given.
                ExitProcess(if got == 0 { msg.wparam as u32 } else { 103 });
            }
            TranslateMessage(&raw const msg);
            DispatchMessageW(&raw const msg);
        }
    }
}

/// What a search over the desktop's windows is looking for and found.
#[repr(C)]
struct Search {
    pid: u32,
    found: Hwnd,
    windows: u32,
}

extern "system" fn look(hwnd: Hwnd, param: isize) -> Bool {
    // SAFETY: `param` is the `Search` the caller passed to EnumWindows,
    // alive for the whole call.
    let search = unsafe { &mut *(param as *mut Search) };
    search.windows += 1;
    let mut pid = 0u32;
    // SAFETY: asks whose this listed window is.
    let visible = unsafe {
        GetWindowThreadProcessId(hwnd, &raw mut pid);
        IsWindowVisible(hwnd) != 0
    };
    if pid == search.pid && visible {
        search.found = hwnd;
        return 0; // stop: one window of that process is enough
    }
    1
}

/// The first visible top-level window of process `pid`, and how many
/// windows the desktop listed on the way (0 windows at all means the
/// desktop answered nothing, which is not the same as a process with
/// none).
fn window_of(pid: u32) -> (Hwnd, u32) {
    let mut search = Search { pid, found: core::ptr::null_mut(), windows: 0 };
    // SAFETY: `look` is this program's own, and `search` outlives the call.
    unsafe { EnumWindows(look, (&raw mut search) as isize) };
    (search.found, search.windows)
}

/// Waits for a window of `pid` to be listed, saying what it is waiting
/// for every 10 s; a child that never shows one ends the run at xtask's
/// limit (no clock of our own).
fn wait_for_window(pid: u32, process: Handle) -> Hwnd {
    // SAFETY: reads the tick count, for the 10 s reminder only.
    let mut said = unsafe { GetTickCount() };
    loop {
        let (hwnd, _) = window_of(pid);
        if !hwnd.is_null() {
            return hwnd;
        }
        // SAFETY: a child that died has no window to wait for.
        if unsafe { WaitForSingleObject(process, 10) } != WAIT_TIMEOUT {
            say(b"the child ended before its window appeared");
            failed(line!());
        }
        // SAFETY: the tick count again, for the reminder.
        if unsafe { GetTickCount() }.wrapping_sub(said) >= 10_000 {
            // SAFETY: as above.
            said = unsafe { GetTickCount() };
            say(b"waiting for the child's window");
        }
    }
}

/// This program again, with `mode` as its only argument.
fn spawn(mode: &[u8]) -> ProcessInformation {
    let mut path = [0u16; 260];
    // SAFETY: our own image path into our own buffer.
    let n = unsafe { GetModuleFileNameW(core::ptr::null_mut(), path.as_mut_ptr(), 260) };
    if n == 0 || n >= 260 {
        failed(line!());
    }
    // `"<path>" <mode>`, which CreateProcessW may write in place.
    let mut line = [0u16; 300];
    let mut at = 0;
    line[at] = u16::from(b'"');
    at += 1;
    line[at..at + n as usize].copy_from_slice(&path[..n as usize]);
    at += n as usize;
    line[at] = u16::from(b'"');
    at += 1;
    line[at] = u16::from(b' ');
    at += 1;
    for &b in mode {
        line[at] = u16::from(b);
        at += 1;
    }
    line[at] = 0;
    let startup = StartupInfo { cb: core::mem::size_of::<StartupInfo>() as u32, rest: [0; 100] };
    let mut info = ProcessInformation {
        process: core::ptr::null_mut(),
        thread: core::ptr::null_mut(),
        process_id: 0,
        thread_id: 0,
    };
    // SAFETY: starts this same image with one argument.
    let started = unsafe {
        CreateProcessW(
            path.as_ptr(),
            line.as_mut_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            0,
            0,
            core::ptr::null(),
            core::ptr::null(),
            &raw const startup,
            &raw mut info,
        )
    };
    CHECK.fetch_add(1, Ordering::SeqCst);
    if started == 0 {
        failed(line!());
    }
    info
}

/// The first argument on our command line, if there is one.
fn argument() -> Option<[u8; 8]> {
    // SAFETY: the command line this process was given, NUL terminated.
    let line = unsafe { GetCommandLineW() };
    let mut at = 0usize;
    let mut quoted = false;
    let mut word = [0u8; 8];
    let mut len = 0;
    let mut seen_space = false;
    loop {
        // SAFETY: walks to the terminator.
        let c = unsafe { *line.add(at) };
        if c == 0 {
            break;
        }
        at += 1;
        if c == u16::from(b'"') {
            quoted = !quoted;
            continue;
        }
        if c == u16::from(b' ') && !quoted {
            if len > 0 {
                break;
            }
            seen_space = true;
            continue;
        }
        if seen_space && len < word.len() {
            word[len] = c as u8;
            len += 1;
        }
    }
    (len > 0).then_some(word)
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    if let Some(mode) = argument() {
        if mode.starts_with(b"deaf") {
            child(true);
        }
        if mode.starts_with(b"altf4") {
            ALTF4.store(1, Ordering::SeqCst);
            child(false);
        }
        if mode.starts_with(b"child") {
            child(false);
        }
    }

    // 1. A program finds another program's window knowing only its pid.
    let child = spawn(b"child");
    let hwnd = wait_for_window(child.process_id, child.process);
    let (found, windows) = window_of(child.process_id);
    check!(found == hwnd);
    check!(windows >= 1);
    let mut whose = 0u32;
    // SAFETY: asks whose the window we found is.
    let thread = unsafe { GetWindowThreadProcessId(hwnd, &raw mut whose) };
    check!(whose == child.process_id);
    check!(thread != 0);
    // SAFETY: our own pid, which is not the child's.
    check!(unsafe { GetCurrentProcessId() } != child.process_id);

    // 2. A posted close ends it, with the code its own WM_DESTROY chose.
    // SAFETY: posts to a window of another process, as a shell does.
    unsafe { SetLastError(SENTINEL) };
    // SAFETY: the window is this child's, found above.
    let posted = unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) };
    check!(posted != 0);
    // SAFETY: waits for the child the close was meant for.
    check!(unsafe { WaitForSingleObject(child.process, 30_000) } == 0);
    let mut code = 0u32;
    // SAFETY: reads the ended child's exit code.
    check!(unsafe { GetExitCodeProcess(child.process, &raw mut code) } != 0);
    check!(code == CHILD_EXIT);

    // 3. Afterwards the window is gone, by either way of asking.
    // SAFETY: the handle of a window that has been destroyed.
    check!(unsafe { IsWindow(hwnd) } == 0);
    check!(window_of(child.process_id).0.is_null());
    // SAFETY: handles of a process that has ended.
    unsafe {
        CloseHandle(child.thread);
        CloseHandle(child.process);
    }

    // 4. A program that answers the close itself stays up: a posted
    // close is a request, not an order.
    let deaf = spawn(b"deaf");
    let window = wait_for_window(deaf.process_id, deaf.process);
    // SAFETY: posts to the deaf child's window.
    check!(unsafe { PostMessageW(window, WM_CLOSE, 0, 0) } != 0);
    // SAFETY: gives it time to answer, then looks: still running.
    unsafe { Sleep(500) };
    // SAFETY: the deaf child's process handle.
    check!(unsafe { WaitForSingleObject(deaf.process, 0) } == WAIT_TIMEOUT);
    // SAFETY: its window stands, since nothing destroyed it.
    check!(unsafe { IsWindow(window) } != 0);
    // SAFETY: ends the child the close could not; its exit code is ours
    // and not its own, which is the difference being shown.
    unsafe {
        TerminateProcess(deaf.process, 9);
        WaitForSingleObject(deaf.process, 30_000);
        CloseHandle(deaf.thread);
        CloseHandle(deaf.process);
    }

    say(b"ok");
    // SAFETY: ends the process.
    unsafe { ExitProcess(0) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}
