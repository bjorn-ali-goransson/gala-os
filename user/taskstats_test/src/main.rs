//! The task manager's statistics and its Copy button (ROADMAP TM step
//! 3 and step 4): the kernel's per-thread scheduling statistics
//! (GalaTasks op 4, `nt::tasks`; `sched::stats`) and what Task Manager's
//! Copy button puts on the clipboard. gala's own call: on Windows, whose
//! ntdll has no GalaTasks, those checks say so and pass.
//!
//! What runs: this program starts four threads whose behaviour is known,
//! so that every statistic has an expected answer --
//!
//! - **spin**: a tight loop, so it keeps a processor busy: the busiest
//!   thread of the run (with a processor to itself nothing switches it
//!   away, so its switch count is the sleeping thread's business, not
//!   its own);
//! - **sleep**: `Sleep(50)` for ever: blocked in a timer wait about
//!   50 ms at a time;
//! - **event**: `WaitForSingleObject` on an event nothing signals:
//!   blocked on an object for the whole run, and still blocked when the
//!   view is read;
//! - **pipe**: `ReadFile` on a pipe nothing writes to: blocked in the
//!   pipe, which is the wait the view must name as such.
//!
//! Checked on real Windows first, through NtQuerySystemInformation's
//! SystemProcessInformation (which both personalities answer; measured
//! on a Windows 11 machine, build 26200):
//! - every thread of this process is listed, with its ClientId's thread
//!   id as GetCurrentThreadId gives it;
//! - ContextSwitches rises over a second for the sleeping thread, which
//!   gives its processor up and is given one again twenty times a
//!   second, and does not move for the two blocked for good (a spinning
//!   thread is never taken off a processor it has to itself, so its own
//!   count says nothing);
//! - ThreadState is 2 (Running) for the thread making the call and 5
//!   (Waiting) for a thread blocked on an event, and WaitReason is 6
//!   (UserRequest) for every thread of the process -- which is why
//!   Windows' WaitReason cannot say where a thread waits and gala's
//!   Wait column is gala's own answer.
//!
//! Checked on gala (GalaTasks op 4):
//! - the answer's layout is the one this build reads (its bucket and
//!   class counts), and it lists every thread of this process, the
//!   kernel's own threads among them;
//! - the spinning thread has the largest share of the processors over a
//!   measured window and the most context switches a second;
//! - the sleeping thread is blocked in `Timer` about 50 ms at a time
//!   (p50 between 40 and 150 ms: a histogram bucket is up to a quarter
//!   above its values, and a sleep wakes a tick late);
//! - the thread on the event is `Event` and the one on the pipe is
//!   `Pipe`, each still waiting, and the pipe's wait site is in
//!   `nt/pipe.rs`;
//! - every histogram's p50 is at most its p95 and that at most its p99;
//! - the window is the difference between two samples: the spinning
//!   thread's CPU over one second is a processor's worth and the
//!   blocked threads' is nothing;
//! - the blocked time split by wait class puts the sleeping thread's
//!   time in `Timer` and the pipe reader's in `Pipe`;
//! - `gala stats` lists the threads and `gala stats --copy` prints the
//!   view's text; `gala ps --copy` prints the Details view's.
//!
//! Then it prints `taskstats_test: ready` and the screen check (scenario
//! `taskstats`) opens Task Manager with Ctrl+Shift+Esc, shows the
//! Statistics view, picks the 10 s window and presses Copy; this program
//! reads the clipboard and checks the text against the view
//! (`taskstats_test: copy ok`). The check then selects a row and presses
//! Ctrl+C, and the text is that row alone
//! (`taskstats_test: one row copied`). Alt+F4 closes Task Manager last.
//!
//! Prints `taskstats_test: ok`, or exits with the number of the failing
//! check.

#![no_std]
#![no_main]

extern crate alloc;

use gala_heap as _;

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use taskmgr::{StatSort, Stats, Thread, Window};

type Bool = i32;
type Handle = *mut c_void;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit: Bool,
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn CloseHandle(h: Handle) -> Bool;
    fn GetModuleHandleA(name: *const u8) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn GetCurrentThreadId() -> u32;
    fn GetCurrentProcessId() -> u32;
    fn GetLastError() -> u32;
    fn CreateEventW(sa: *mut c_void, manual: Bool, signaled: Bool, name: *const u16) -> Handle;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetExitCodeProcess(h: Handle, code: *mut u32) -> Bool;
    fn CreatePipe(
        read: *mut Handle,
        write: *mut Handle,
        sa: *const SecurityAttributes,
        size: u32,
    ) -> Bool;
    fn SetHandleInformation(h: Handle, mask: u32, flags: u32) -> Bool;
    fn Sleep(ms: u32);
    fn GetTickCount() -> u32;
    fn CreateThread(
        sa: *mut c_void,
        stack: usize,
        start: extern "system" fn(*mut c_void) -> u32,
        param: *mut c_void,
        flags: u32,
        id: *mut u32,
    ) -> Handle;
    #[allow(clippy::too_many_arguments)]
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *mut c_void,
        thread_attributes: *mut c_void,
        inherit: Bool,
        flags: u32,
        environment: *mut c_void,
        directory: *const u16,
        startup: *const u8,
        info: *mut [usize; 3],
    ) -> Bool;
    fn GlobalLock(mem: Handle) -> *mut c_void;
    fn GlobalUnlock(mem: Handle) -> Bool;
    fn GlobalSize(mem: Handle) -> usize;
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn OpenClipboard(owner: Handle) -> Bool;
    fn CloseClipboard() -> Bool;
    fn GetClipboardData(format: u32) -> usize;
    fn FindWindowW(class: *const u16, title: *const u16) -> Handle;
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtQuerySystemInformation(class: u32, buf: *mut u8, len: u32, ret: *mut u32) -> u32;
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

const NAME: &str = "taskstats_test";
const STARTF_USESTDHANDLES: u32 = 0x100;
const HANDLE_FLAG_INHERIT: u32 = 1;
const SYSTEM_PROCESS_INFORMATION: u32 = 5;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
const CF_UNICODETEXT: u32 = 13;
/// SYSTEM_PROCESS_INFORMATION's size on x64 and its thread entries'.
const PROCESS_ENTRY: usize = 0x100;
const THREAD_ENTRY: usize = 0x50;
/// KTHREAD_STATE Running and Waiting, and KWAIT_REASON UserRequest, as
/// measured on a Windows 11 machine.
const THREAD_RUNNING: u32 = 2;
const THREAD_WAITING: u32 = 5;
const WAIT_USER_REQUEST: u32 = 6;
/// The wait classes, by the index the kernel sends (`sched::stats`).
const WAIT_EVENT: u32 = 1;
const WAIT_TIMER: u32 = 2;
const WAIT_PIPE: u32 = 3;
/// How long the sleeping thread sleeps each time.
const SLEEP_MS: u32 = 50;
/// How long a check waits for the screen to do its part. Longer than a
/// screen step's own budget, so a step that does not happen is reported
/// by the screen check, which knows what it was waiting for, and not by
/// this program giving up first.
const SCREEN_WAIT_MS: u32 = 180_000;

type GalaTasksFn = unsafe extern "system" fn(u32, usize, *mut u8, u32, *mut u32) -> u32;

// ---- Output ----------------------------------------------------------------

fn print(text: &str) {
    let mut written = 0;
    // SAFETY: a valid buffer and out pointer.
    unsafe {
        WriteFile(
            GetStdHandle(-11i32 as u32),
            text.as_ptr(),
            text.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        )
    };
}

fn line(text: &str) {
    let mut s = String::from(NAME);
    s.push_str(": ");
    s.push_str(text);
    s.push_str("\r\n");
    print(&s);
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, what: &str) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        let mut s = String::new();
        let _ = write!(
            s,
            "check {} failed (line {}): {what}",
            self.0,
            core::panic::Location::caller().line()
        );
        line(&s);
        Err(self.0)
    }
}

// ---- The threads whose behaviour is known ----------------------------------

/// Their thread ids, filled in as each starts.
static TIDS: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];
/// The spinning thread spins while this is set, which is until the
/// statistics have been read. It is cleared before the screen check
/// runs, so the rest of the run is not measured against a processor
/// held down by this program (under TCG that processor is the host's).
static SPINNING: AtomicBool = AtomicBool::new(true);
const SPIN: usize = 0;
const SLEEPER: usize = 1;
const EVENT: usize = 2;
const READER: usize = 3;

/// This thread is `which`.
fn i_am(which: usize) {
    // SAFETY: a plain call.
    TIDS[which].store(unsafe { GetCurrentThreadId() }, Ordering::Relaxed);
}

extern "system" fn spin(_: *mut c_void) -> u32 {
    i_am(SPIN);
    let mut x = 0u64;
    loop {
        for _ in 0..100_000 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            // The compiler must not see the loop as dead.
            if x == 1 {
                // SAFETY: a plain call.
                unsafe { Sleep(0) };
            }
        }
        if !SPINNING.load(Ordering::Relaxed) {
            // Still a thread with a row, but no longer a load.
            // SAFETY: a plain call.
            unsafe { Sleep(50) };
        }
    }
}

extern "system" fn sleeper(_: *mut c_void) -> u32 {
    i_am(SLEEPER);
    loop {
        // SAFETY: a plain call.
        unsafe { Sleep(SLEEP_MS) };
    }
}

extern "system" fn on_event(_: *mut c_void) -> u32 {
    i_am(EVENT);
    // SAFETY: a manual-reset event nobody signals, waited on for good.
    unsafe {
        let h = CreateEventW(core::ptr::null_mut(), 1, 0, core::ptr::null());
        WaitForSingleObject(h, 0xffff_ffff);
    }
    0
}

extern "system" fn on_pipe(_: *mut c_void) -> u32 {
    i_am(READER);
    // The write end stays open on this thread's stack for the whole
    // run, so nothing ends the read: that is the Pipe wait the view
    // must name.
    let (r, _w) = pipe();
    let mut buf = [0u8; 16];
    let mut got = 0;
    // SAFETY: a valid buffer and out pointer.
    unsafe { ReadFile(r, buf.as_mut_ptr(), 16, &mut got, core::ptr::null_mut()) };
    0
}

fn thread(start: extern "system" fn(*mut c_void) -> u32) -> Handle {
    // SAFETY: a plain call with a valid entry point.
    unsafe {
        CreateThread(
            core::ptr::null_mut(),
            0,
            start,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
        )
    }
}

/// The four threads' ids once each has set its own.
fn worker_tids() -> Option<[u32; 4]> {
    // SAFETY: a plain call.
    let start = unsafe { GetTickCount() };
    loop {
        let ids = core::array::from_fn(|i| TIDS[i].load(Ordering::Relaxed));
        if ids.iter().all(|&id: &u32| id != 0) {
            return Some(ids);
        }
        // SAFETY: plain calls.
        unsafe {
            if GetTickCount().wrapping_sub(start) > 10_000 {
                return None;
            }
            Sleep(10);
        }
    }
}

// ---- Text and processes ----------------------------------------------------

fn wide(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

/// A pipe; (read, write), neither inherited.
fn pipe() -> (Handle, Handle) {
    let sa = SecurityAttributes {
        length: core::mem::size_of::<SecurityAttributes>() as u32,
        descriptor: core::ptr::null_mut(),
        inherit: 0,
    };
    let (mut r, mut w) = (core::ptr::null_mut(), core::ptr::null_mut());
    // SAFETY: valid out pointers.
    unsafe { CreatePipe(&mut r, &mut w, &sa, 65536) };
    (r, w)
}

/// Runs `exe args` to its end: (exit code, standard output).
fn run(exe: &str, args: &str) -> (u32, Vec<u8>) {
    let (out_r, out_w) = pipe();
    // SAFETY: a plain call.
    let stdin = unsafe { GetStdHandle(-10i32 as u32) };
    let mut cmd = String::from("\"");
    cmd.push_str(exe);
    cmd.push_str("\" ");
    cmd.push_str(args);
    let mut cmd = wide(&cmd);
    let app = wide(exe);
    let mut startup = [0u8; 104];
    startup[0] = 104;
    startup[60..64].copy_from_slice(&STARTF_USESTDHANDLES.to_le_bytes());
    for (i, h) in [stdin, out_w, out_w].iter().enumerate() {
        // SAFETY: a handle this program holds.
        unsafe { SetHandleInformation(*h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
        startup[80 + 8 * i..88 + 8 * i].copy_from_slice(&(*h as u64).to_le_bytes());
    }
    let mut info = [0usize; 3];
    let null = core::ptr::null_mut();
    // SAFETY: valid strings, STARTUPINFOW and PROCESS_INFORMATION.
    let ok = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmd.as_mut_ptr(),
            null,
            null,
            1,
            0,
            null,
            core::ptr::null(),
            startup.as_ptr(),
            &mut info,
        )
    };
    if ok == 0 {
        return (0xdead_0000, Vec::new());
    }
    // SAFETY: handles this program holds.
    unsafe {
        CloseHandle(info[1] as Handle);
        CloseHandle(out_w);
    }
    let h = info[0] as Handle;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let mut got = 0;
        // SAFETY: a valid buffer and out pointer.
        let ok =
            unsafe { ReadFile(out_r, buf.as_mut_ptr(), 4096, &mut got, core::ptr::null_mut()) };
        if ok == 0 || got == 0 {
            break;
        }
        out.extend_from_slice(&buf[..got as usize]);
    }
    let mut code = 0xdead_0001;
    // SAFETY: handles this program holds.
    unsafe {
        if WaitForSingleObject(h, 60_000) == 0 {
            GetExitCodeProcess(h, &mut code);
        }
        CloseHandle(h);
        CloseHandle(out_r);
    }
    (code, out)
}

// ---- Windows' own thread information ---------------------------------------

/// One thread as SYSTEM_THREAD_INFORMATION reports it.
#[derive(Clone, Copy, Default)]
struct NtThread {
    tid: u64,
    switches: u32,
    state: u32,
    wait_reason: u32,
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap_or([0; 4]))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap_or([0; 8]))
}

/// This process's threads as NtQuerySystemInformation gives them.
fn nt_threads() -> Vec<NtThread> {
    let pid = u64::from(
        // SAFETY: a plain call.
        unsafe { GetCurrentProcessId() },
    );
    let mut size = 256 * 1024;
    let buf = loop {
        let mut buf = alloc::vec![0u8; size];
        let mut needed = 0u32;
        // SAFETY: a buffer of its stated size and an out pointer.
        let s = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION,
                buf.as_mut_ptr(),
                size as u32,
                &mut needed,
            )
        };
        if s == STATUS_INFO_LENGTH_MISMATCH || s == STATUS_BUFFER_TOO_SMALL {
            size = needed as usize + 65536;
            continue;
        }
        if s != 0 {
            return Vec::new();
        }
        break buf;
    };
    let mut at = 0usize;
    loop {
        if at + PROCESS_ENTRY > buf.len() {
            return Vec::new();
        }
        if u64_at(&buf, at + 0x50) == pid {
            let n = u32_at(&buf, at + 4) as usize;
            let mut out = Vec::new();
            for i in 0..n {
                let t = at + PROCESS_ENTRY + THREAD_ENTRY * i;
                if t + THREAD_ENTRY > buf.len() {
                    break;
                }
                out.push(NtThread {
                    tid: u64_at(&buf, t + 0x30),
                    switches: u32_at(&buf, t + 0x40),
                    state: u32_at(&buf, t + 0x44),
                    wait_reason: u32_at(&buf, t + 0x48),
                });
            }
            return out;
        }
        let next = u32_at(&buf, at) as usize;
        if next == 0 {
            return Vec::new();
        }
        at += next;
    }
}

// ---- GalaTasks --------------------------------------------------------------

struct Tasks(GalaTasksFn);

impl Tasks {
    /// GalaTasks if this ntdll has it (gala's).
    fn find() -> Option<Tasks> {
        // SAFETY: plain calls with NUL-terminated names.
        let f = unsafe {
            GetProcAddress(
                GetModuleHandleA(c"ntdll.dll".as_ptr().cast()),
                c"GalaTasks".as_ptr().cast(),
            )
        };
        // SAFETY: GalaTasks' signature (testntdll's stub).
        (!f.is_null())
            .then(|| Tasks(unsafe { core::mem::transmute::<*mut c_void, GalaTasksFn>(f) }))
    }

    fn query(&self, op: u32) -> Result<Vec<u8>, u32> {
        let mut size = 256 * 1024;
        loop {
            let mut buf = alloc::vec![0u8; size];
            let mut needed = 0;
            // SAFETY: a buffer of its stated size and an out pointer.
            let s = unsafe { (self.0)(op, 0, buf.as_mut_ptr(), size as u32, &mut needed) };
            if s == STATUS_BUFFER_TOO_SMALL {
                size = needed as usize + 65536;
                continue;
            }
            if s != 0 {
                return Err(s);
            }
            buf.truncate(needed as usize);
            return Ok(buf);
        }
    }

    /// (the monotonic time, the processors, the threads).
    fn threads(&self) -> Option<(u64, u32, Vec<Thread>)> {
        taskmgr::parse_threads(&self.query(4).ok()?)
    }
}

// ---- The clipboard ---------------------------------------------------------

/// The clipboard's text, or the error OpenClipboard gave (0 for no text
/// of that format).
fn clipboard_text() -> Result<String, u32> {
    // SAFETY: the clipboard is opened and closed here; the block
    // GetClipboardData gives is the clipboard's and only read.
    unsafe {
        if OpenClipboard(core::ptr::null_mut()) == 0 {
            return Err(GetLastError());
        }
        let mem = GetClipboardData(CF_UNICODETEXT) as Handle;
        if mem.is_null() {
            CloseClipboard();
            return Err(0);
        }
        let at = GlobalLock(mem);
        if at.is_null() {
            CloseClipboard();
            return Err(0);
        }
        let units = GlobalSize(mem) / 2;
        let text = core::slice::from_raw_parts(at.cast::<u16>(), units);
        let n = text.iter().position(|&c| c == 0).unwrap_or(units);
        let out = String::from_utf16_lossy(&text[..n]);
        GlobalUnlock(mem);
        CloseClipboard();
        Ok(out)
    }
}

/// Waits up to `ms` for the clipboard to hold a text that `f` accepts.
fn wait_for_clipboard(ms: u32, f: impl Fn(&str) -> bool) -> Option<String> {
    // SAFETY: a plain call.
    let start = unsafe { GetTickCount() };
    loop {
        if let Ok(text) = clipboard_text()
            && f(&text)
        {
            return Some(text);
        }
        // SAFETY: plain calls.
        unsafe {
            if GetTickCount().wrapping_sub(start) > ms {
                return None;
            }
            Sleep(100);
        }
    }
}

// ---- The checks ------------------------------------------------------------

/// The row of `threads` whose thread id is `tid`.
fn by_tid(threads: &[Thread], tid: u32) -> Option<&Thread> {
    threads.iter().find(|t| t.tid == u64::from(tid))
}

/// Windows' own thread information, which both personalities answer.
fn windows_checks(c: &mut Checks, tids: [u32; 4]) -> Result<(), u32> {
    let before = nt_threads();
    c.ok(before.len() >= 5, "SystemProcessInformation lists this process's five threads")?;
    // SAFETY: a plain call.
    let me = u64::from(unsafe { GetCurrentThreadId() });
    c.ok(before.iter().any(|t| t.tid == me), "the calling thread is listed by its id")?;
    for tid in tids {
        c.ok(
            before.iter().any(|t| t.tid == u64::from(tid)),
            "every thread this program started is listed",
        )?;
    }
    let find = |list: &[NtThread], tid: u32| -> NtThread {
        list.iter().copied().find(|t| t.tid == u64::from(tid)).unwrap_or_default()
    };
    c.ok(
        find(&before, tids[0]).wait_reason == WAIT_USER_REQUEST,
        "WaitReason is UserRequest (6), the one Windows gives every thread of a program",
    )?;
    c.ok(
        before.iter().find(|t| t.tid == me).map(|t| t.state) == Some(THREAD_RUNNING),
        "the thread making the call reads ThreadState Running (2)",
    )?;
    c.ok(
        find(&before, tids[2]).state == THREAD_WAITING,
        "a thread blocked on an event reads ThreadState Waiting (5)",
    )?;
    // SAFETY: a plain call.
    unsafe { Sleep(1000) };
    let after = nt_threads();
    // The sleeping thread and not the spinning one: a thread is switched
    // to when it is given a processor, and one that already has a
    // processor to itself is never taken off it. On a Windows desktop
    // something else always wants the processor, so a spinning thread's
    // count rises there; on a machine with one to spare it need not, so
    // the count that must rise is the one of the thread that gives its
    // processor up twenty times a second.
    let (a, b) = (find(&before, tids[1]), find(&after, tids[1]));
    c.ok(
        b.switches.wrapping_sub(a.switches) > 0,
        "the sleeping thread's ContextSwitches rises over a second",
    )?;
    let (a, b) = (find(&before, tids[2]), find(&after, tids[2]));
    c.ok(
        a.switches == b.switches,
        "a thread blocked for good does not switch (its ContextSwitches stands still)",
    )?;
    Ok(())
}

/// Every histogram of every row reads p50 <= p95 <= p99: the percentiles
/// come out of the same buckets and cannot cross.
fn percentiles_are_ordered(c: &mut Checks, rows: &[taskmgr::StatRow]) -> Result<(), u32> {
    let mut bad = 0;
    for row in rows {
        for h in [&row.latency, &row.slice, &row.blocked] {
            let (p50, p95, p99) = (h.quantile(500), h.quantile(950), h.quantile(990));
            if p50 > p95 || p95 > p99 {
                bad += 1;
            }
        }
    }
    let mut s = String::new();
    let _ = write!(s, "p50 <= p95 <= p99 in every histogram ({bad} out of order)");
    c.ok(bad == 0, &s)
}

fn gala_checks(c: &mut Checks, tasks: &Tasks, tids: [u32; 4]) -> Result<(), u32> {
    let [spin_tid, sleep_tid, event_tid, pipe_tid] = tids;
    let first = tasks.threads();
    c.ok(first.is_some(), "the threads' answer has the layout this build reads")?;
    let (now, cpus, threads) = first.unwrap_or((0, 0, Vec::new()));
    c.ok(now > 0 && cpus >= 1, "the header's time and processors")?;
    c.ok(threads.len() >= 5, "every thread is listed, the kernel's own among them")?;
    for tid in tids {
        let mut s = String::new();
        let _ = write!(s, "thread {tid} is listed");
        c.ok(by_tid(&threads, tid).is_some(), &s)?;
    }
    c.ok(
        threads.iter().any(|t| t.pid == 0 && t.tid == 0),
        "a thread of the kernel's own is listed with no process",
    )?;
    c.ok(threads.iter().any(Thread::is_idle), "a processor's idle thread is listed as idle")?;
    // The window: two samples a second apart, as the view takes them.
    let mut samples = Stats::default();
    samples.update(now, threads);
    // SAFETY: a plain call.
    unsafe { Sleep(1000) };
    let (now, cpus, threads) = tasks.threads().unwrap_or((0, 0, Vec::new()));
    samples.update(now, threads.clone());
    let span = samples.span_ns(Window::Second);
    c.ok(span >= 500_000_000, "the window covers the second between the samples")?;
    let rows = samples.rows(Window::Second, cpus, StatSort::default(), "");
    percentiles_are_ordered(c, &rows)?;
    let row = |tid: u32| rows.iter().find(|r| r.tid == u64::from(tid));
    let spin = row(spin_tid).cloned().unwrap_or_default();
    let sleeper = row(sleep_tid).cloned().unwrap_or_default();
    let event = row(event_tid).cloned().unwrap_or_default();
    let reader = row(pipe_tid).cloned().unwrap_or_default();
    // The spinning thread: a whole processor of however many there are,
    // which on one processor is everything and on two is half.
    let share = 1000 / cpus.max(1);
    let mut s = String::new();
    let _ = write!(s, "the spinning thread has about a processor ({} of {cpus})", spin.cpu);
    c.ok(spin.cpu + spin.cpu / 2 >= share, &s)?;
    c.ok(
        spin.cpu > sleeper.cpu && spin.cpu > event.cpu && spin.cpu > reader.cpu,
        "it is the busiest of this program's threads",
    )?;
    c.ok(
        rows.iter().find(|r| !r.is_idle()).map(|r| r.sched_id) == Some(spin.sched_id),
        "the default sort puts the busiest thread first (the idle threads last)",
    )?;
    c.ok(
        rows.iter().rev().take_while(|r| r.is_idle()).count() >= 1,
        "a processor's idle thread is listed, after every thread that runs",
    )?;
    // Not the spinning thread: with a processor to itself and nothing
    // else runnable, nothing switches it away, so its switch count over
    // the window is nothing. The thread that sleeps is switched to every
    // time it wakes.
    c.ok(sleeper.switches > 0, "a thread that sleeps and wakes is switched to every time")?;
    c.ok(
        event.switches == 0 && reader.switches == 0,
        "a thread blocked for good is not switched to",
    )?;
    // The sleeping thread: a timer wait of about the sleep, every time.
    // Where it waits is a property of the moment it waits; it wakes every
    // SLEEP_MS and runs between its sleeps, which a read can land in (on
    // a slow processor too often to call it rare). So the claim is
    // checked on a read that finds it waiting: reads SLEEP_MS / 5 apart,
    // over four of its periods, of which it spends almost all asleep.
    let mut waiting = None;
    let mut reads = 0;
    while reads < 20 && waiting.is_none() {
        reads += 1;
        let (_, _, now_threads) = tasks.threads().unwrap_or((0, 0, Vec::new()));
        waiting = by_tid(&now_threads, sleep_tid).filter(|t| t.waiting_ns > 0).cloned();
        if waiting.is_none() {
            // SAFETY: a plain call.
            unsafe { Sleep(SLEEP_MS / 5) };
        }
    }
    let mut s = String::new();
    let _ = write!(s, "the sleeping thread is found waiting (read {reads} times)");
    c.ok(waiting.is_some(), &s)?;
    c.ok(waiting.map(|t| t.wait) == Some(WAIT_TIMER), "the sleeping thread waits on Timer")?;
    let p50 = sleeper.blocked.quantile(500);
    let mut s = String::new();
    let _ = write!(s, "its blocked p50 is about the {SLEEP_MS} ms it sleeps (read {p50} ns)");
    c.ok((40_000_000..=150_000_000).contains(&p50), &s)?;
    c.ok(
        sleeper.blocked.count >= 5,
        "it has slept several times in the window (a sleep a bucket, not a mean)",
    )?;
    // The event and the pipe: still blocked, and the pipe says where.
    c.ok(event.wait == WAIT_EVENT, "the thread on the event waits on Event")?;
    c.ok(event.waiting_ns > 0, "it is still waiting, and for how long is known")?;
    c.ok(reader.wait == WAIT_PIPE, "the thread on the pipe waits on Pipe")?;
    c.ok(reader.waiting_ns > 0, "it is still waiting too")?;
    let mut s = String::new();
    let _ = write!(s, "the pipe's wait site is in nt/pipe.rs (read \"{}\")", reader.site);
    c.ok(reader.site.starts_with("nt/pipe.rs:"), &s)?;
    c.ok(
        !reader.site.contains("/home/") && !reader.site.contains("src/"),
        "a wait site names no build directory of anybody's",
    )?;
    // The blocked time, split by what was waited on.
    let waits = samples.waits(Window::Second, &rows);
    let class_ns = |k: u32| waits.iter().find(|w| w.class == k).map_or(0, |w| w.ns);
    c.ok(class_ns(WAIT_TIMER) > 0, "the window's blocked time has a Timer share")?;
    let whole = by_tid(&threads, sleep_tid).cloned().unwrap_or_default();
    let timer = whole.blocked_by_class[WAIT_TIMER as usize];
    let total: u64 = whole.blocked_by_class.iter().sum();
    let mut s = String::new();
    let _ = write!(s, "the sleeping thread's blocked time is Timer's ({timer} of {total})");
    c.ok(total > 0 && timer * 10 >= total * 8, &s)?;
    let whole = by_tid(&threads, pipe_tid).cloned().unwrap_or_default();
    c.ok(
        whole
            .blocked_by_class
            .iter()
            .enumerate()
            .all(|(k, &ns)| ns == 0 || k == WAIT_PIPE as usize),
        "the pipe reader's blocked time is the pipe's and nothing else's",
    )?;
    // The Copy text of what the view shows.
    let columns: Vec<(&str, &str)> =
        taskmgr::STAT_COLUMNS.iter().map(|c| (c.title(), c.unit())).collect();
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|r| taskmgr::STAT_COLUMNS.iter().map(|&c| taskmgr::stat_cell(r, c)).collect())
        .collect();
    let sort = taskmgr::sort_text("CPU", true);
    let head = taskmgr::CopyHead {
        view: "Statistics",
        build: "gala-os test",
        at_ns: now,
        span_ns: span,
        sort: &sort,
        filter: "",
        selected_only: false,
    };
    let text = taskmgr::copy_text(&head, &columns, &cells);
    c.ok(text.starts_with("# gala Task Manager -- Statistics"), "the Copy text names the view")?;
    c.ok(text.contains("| Thread | PID | CPU (%) |"), "its table's header carries the units")?;
    let mut s = String::new();
    let _ = write!(s, "({spin_tid})");
    c.ok(text.contains(&s), "the busiest thread is a row of it")?;
    Ok(())
}

/// `gala stats` and the `--copy` texts.
fn gala_cli_checks(c: &mut Checks) -> Result<(), u32> {
    let (code, out) = run("C:\\gala\\gala.exe", "stats");
    let text = String::from_utf8_lossy(&out).into_owned();
    c.ok(code == 0, "gala stats runs")?;
    c.ok(
        text.contains("THREAD") && text.contains("WHERE THEY WAIT"),
        "it lists the threads and the waits",
    )?;
    c.ok(text.contains(NAME), "this program's threads are in it")?;
    let (code, out) = run("C:\\gala\\gala.exe", "stats --copy");
    let text = String::from_utf8_lossy(&out).into_owned();
    c.ok(code == 0, "gala stats --copy runs")?;
    c.ok(
        text.starts_with("# gala Task Manager -- Statistics"),
        "it prints the view's text, which the Copy button puts on the clipboard",
    )?;
    c.ok(text.contains("- build: gala-os "), "the text says which build it came from")?;
    c.ok(text.contains("| Wait | Blocked | Share (%) | Waiting now |"), "and where they wait")?;
    let (code, out) = run("C:\\gala\\gala.exe", "ps --copy");
    let text = String::from_utf8_lossy(&out).into_owned();
    c.ok(code == 0, "gala ps --copy runs")?;
    c.ok(text.starts_with("# gala Task Manager -- Details"), "it prints the Details view's text")?;
    c.ok(text.contains(NAME), "with this program's row in it")?;
    let (code, _) = run("C:\\gala\\gala.exe", "stats --nonsense");
    c.ok(code == 1, "an argument it does not know is a usage error")?;
    Ok(())
}

/// What Task Manager's Copy button and Ctrl+C put on the clipboard,
/// which the screen check presses (scenario `taskstats`).
fn copy_checks(c: &mut Checks, spin_tid: u32) -> Result<(), u32> {
    let text = wait_for_clipboard(SCREEN_WAIT_MS, |t| {
        t.starts_with("# gala Task Manager -- Statistics") && t.contains("(what the view shows)")
    });
    c.ok(text.is_some(), "Copy put the Statistics view on the clipboard as text")?;
    let text = text.unwrap_or_default();
    c.ok(text.contains("- build: gala-os "), "the text says which build the view came from")?;
    c.ok(text.contains("- window: "), "and over what window its numbers are")?;
    c.ok(text.contains("- sort: CPU, descending"), "and how it is sorted")?;
    c.ok(text.contains("- filter: (none)"), "and that nothing is filtered out")?;
    c.ok(text.contains("| Thread | PID | CPU (%) |"), "its table's header carries the units")?;
    c.ok(text.contains("| --- | --- |"), "it is a Markdown table")?;
    let mut s = String::new();
    let _ = write!(s, "({spin_tid})");
    c.ok(text.contains(&s), "the busiest thread is a row of it")?;
    c.ok(
        text.contains("Where they wait (the window's blocked time)"),
        "the waits under the list are copied with it",
    )?;
    c.ok(!text.contains("gala-tm") && !text.contains("/home/"), "no build directory is in it")?;
    line("copy ok");
    // The row the check then selects, copied with Ctrl+C: that row alone.
    let text = wait_for_clipboard(SCREEN_WAIT_MS, |t| t.contains("- rows: 1 (the selection)"));
    c.ok(text.is_some(), "Ctrl+C with a row selected copies that row alone")?;
    let text = text.unwrap_or_default();
    // The threads' table, which the waits' table follows: a header, a
    // rule and the one row.
    let table = text
        .split(
            "

",
        )
        .find(|b| b.starts_with("| Thread |"))
        .unwrap_or("");
    let rows = table.lines().count();
    let mut s = String::new();
    let _ = write!(s, "one header, one rule and one row (read {rows} lines)");
    c.ok(rows == 3, &s)?;
    line("one row copied");
    Ok(())
}

fn test() -> Result<(), u32> {
    let mut c = Checks(0);
    for start in [spin, sleeper, on_event, on_pipe] {
        let h = thread(start);
        c.ok(!h.is_null(), "the threads start")?;
    }
    let tids = worker_tids();
    c.ok(tids.is_some(), "each thread says which it is")?;
    let tids = tids.unwrap_or([0; 4]);
    windows_checks(&mut c, tids)?;
    let Some(tasks) = Tasks::find() else {
        line("no GalaTasks in this ntdll (Windows): the statistics are gala's own");
        return Ok(());
    };
    gala_checks(&mut c, &tasks, tids)?;
    gala_cli_checks(&mut c)?;
    SPINNING.store(false, Ordering::Relaxed);
    line("ready");
    copy_checks(&mut c, tids[0])?;
    // Task Manager, one instance, is closed by the check's Alt+F4.
    let class = wide("TaskManagerWindow");
    // SAFETY: plain calls.
    let start = unsafe { GetTickCount() };
    loop {
        // SAFETY: a valid class name.
        let open = unsafe { !FindWindowW(class.as_ptr(), core::ptr::null()).is_null() };
        // SAFETY: a plain call.
        let waited = unsafe { GetTickCount() }.wrapping_sub(start);
        if !open {
            break;
        }
        c.ok(waited < SCREEN_WAIT_MS, "Task Manager closes")?;
        // SAFETY: a plain call.
        unsafe { Sleep(100) };
    }
    line("task manager closed");
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match test() {
        Ok(()) => {
            line("ok");
            0
        }
        Err(n) => n,
    };
    // The pipe's write end is held for the whole run on purpose: the
    // reader must stay blocked (it is the Pipe wait the view shows).
    // SAFETY: ends the process, its threads with it.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process (the kernel logs the exit status).
    unsafe { ExitProcess(0xdead) }
}
