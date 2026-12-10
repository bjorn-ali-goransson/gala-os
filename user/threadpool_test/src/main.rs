//! The thread pool's whole family as Click-to-Run's DLLs use it (ROADMAP
//! OF: AppVIsvApi.dll imports CreateThreadpool, the pool limits and the
//! cleanup groups): private pools and callback environments, work, timer,
//! wait and I/O objects, cleanup groups, the callback-instance functions,
//! TrySubmitThreadpoolCallback. Expected values are those of Wine's
//! conformance tests, which pass on Windows (dlls/ntdll/tests/threadpool.c
//! through the kernel32 functions over the same Tp* calls, and
//! dlls/kernel32/tests/thread.c test_threadpool), and Microsoft's
//! documentation of each function:
//! - Pools: CreateThreadpool; a pool limited to one thread
//!   (SetThreadpoolThreadMaximum) runs one callback at a time and its
//!   CallbackMayRunLong is FALSE while that thread is busy;
//!   SetThreadpoolThreadMinimum is TRUE; Query/SetThreadpoolStackInformation
//!   (the image's stack sizes at first; 64-bit Windows takes sizes of 1,
//!   32-bit Windows refuses them: printed, not checked).
//! - Environments (TP_CALLBACK_ENVIRON, versions 1 and 3): the pool, the
//!   cleanup group and its cancel callback, the finalization callback;
//!   version 3's priorities 0-2; priority 10 is ERROR_INVALID_PARAMETER;
//!   version 9999 is accepted (Windows, unlike Wine's ntdll test).
//! - Work: five posts run five times, one at a time on a one-thread pool;
//!   WaitForThreadpoolWorkCallbacks(TRUE) drops queued ones.
//! - Cleanup groups (test_tp_group_wait, test_tp_group_cancel):
//!   CloseThreadpoolCleanupGroupMembers waits for running callbacks; with
//!   cancellation it drops queued ones and calls each member's cancel
//!   callback once, on the calling thread, with the object's context and
//!   the call's, after the member's running callbacks have returned; not
//!   for an object its callback closed, nor for a finished simple
//!   callback.
//! - Instances (test_tp_instance, test_tp_disassociate):
//!   ReleaseSemaphoreWhenCallbackReturns, the finalization callback;
//!   DisassociateCurrentThreadFromCallback lets WaitForThreadpool*Callbacks
//!   return while the callback goes on, but not the cleanup group's wait.
//! - Timers (test_tp_timer): IsThreadpoolTimerSet is TRUE from
//!   SetThreadpoolTimer until a NULL due time, also after a one-shot fired;
//!   relative, absolute and zero due times, none before its time; a
//!   200 ms period fires three times, each not before its 200 ms more;
//!   SetThreadpoolTimerEx says whether the timer was set.
//! - Waits (test_tp_wait, test_tp_wait_early_closure): the callback's
//!   result is WAIT_OBJECT_0 (the wait took the semaphore's count) or
//!   WAIT_TIMEOUT; a zero timeout fires at once; a NULL handle stops the
//!   wait; two waits on one semaphore released once fire once; a handle
//!   closed after SetThreadpoolWait is still waited on;
//!   SetThreadpoolWaitEx is TRUE when it stopped a pending wait
//!   (documented).
//! - I/O (test_kernel32_tp_io): completions of a pipe's overlapped reads
//!   run the callback with the OVERLAPPED, NO_ERROR and the byte count,
//!   also for a read that completed at once; WaitForThreadpoolIoCallbacks
//!   waits for each StartThreadpoolIo, (TRUE) drops them;
//!   CancelThreadpoolIo; CancelIo's completion is ERROR_OPERATION_ABORTED.
//!
//! `info` lines record what Windows answers where no test has measured
//! it (a pool thread's description, the default pool's
//! CallbackMayRunLong).
//!
//! No check takes a span of the clock to mean something happened (ARCHITECTURE
//! "What a guest's clock follows"): what must come is waited for with no
//! limit (`Checks::comes`, progress every 10 s), timers and timeouts are
//! checked not to come early (`Checks::not_early`, with the times on a
//! failure), and a callback that must be running while the main thread is
//! in a call holds until SystemProcessInformation shows the main thread
//! waiting there (`until_main_waits`).
//!
//! The same source builds `wow64_threadpool_test`, the 32-bit (x86)
//! program. Prints `threadpool_test: ok` (`wow64_threadpool_test: ok`),
//! or `<name>: check N got X (line L)` and exits with N.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use ntrt as _;

#[cfg(not(target_arch = "x86"))]
const NAME: &str = "threadpool_test";
#[cfg(target_arch = "x86")]
const NAME: &str = "wow64_threadpool_test";

type Handle = usize;
type Ptr = *mut c_void;
type SimpleCallback = extern "system" fn(Ptr, Ptr);
type WorkCallback = extern "system" fn(Ptr, Ptr, Ptr);
type WaitCallback = extern "system" fn(Ptr, Ptr, Ptr, u32);
type IoCallback = extern "system" fn(Ptr, Ptr, Ptr, u32, usize, Ptr);
type CancelCallback = extern "system" fn(Ptr, Ptr);

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, overlapped: usize) -> i32;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, overlapped: usize) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn GetLastError() -> u32;
    fn SetLastError(e: u32);
    fn CloseHandle(h: Handle) -> i32;
    fn Sleep(ms: u32);
    fn GetCurrentProcessId() -> u32;
    fn QueryUnbiasedInterruptTime(t: *mut u64) -> i32;
    fn VirtualAlloc(at: usize, size: usize, kind: u32, protect: u32) -> usize;
    fn VirtualFree(at: usize, size: usize, kind: u32) -> i32;
    fn GetCurrentThreadId() -> u32;
    fn GetCurrentThread() -> Handle;
    fn GetModuleHandleW(name: *const u16) -> usize;
    fn GetSystemTimeAsFileTime(t: *mut i64);
    fn CreateSemaphoreW(attrs: usize, initial: i32, max: i32, name: *const u16) -> Handle;
    fn ReleaseSemaphore(h: Handle, count: i32, previous: *mut i32) -> i32;
    fn CreateEventW(attrs: usize, manual: i32, initial: i32, name: *const u16) -> Handle;
    fn GetCurrentProcess() -> Handle;
    fn SetEvent(h: Handle) -> i32;
    fn GetProcessHandleCount(process: Handle, count: *mut u32) -> i32;
    fn CreateWaitableTimerW(attrs: usize, manual: i32, name: *const u16) -> Handle;
    fn SetWaitableTimer(h: Handle, due: *const i64, period: i32, f: usize, a: usize, r: i32)
    -> i32;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn CreateNamedPipeW(
        name: *const u16,
        open_mode: u32,
        pipe_mode: u32,
        instances: u32,
        out_size: u32,
        in_size: u32,
        timeout: u32,
        security: usize,
    ) -> Handle;
    fn CreateFileW(
        path: *const u16,
        access: u32,
        share: u32,
        security: usize,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn CancelIo(h: Handle) -> i32;
    fn GetThreadDescription(h: Handle, out: *mut *mut u16) -> i32;
    fn LocalFree(p: Ptr) -> Ptr;

    fn CreateThreadpool(reserved: Ptr) -> Ptr;
    fn CloseThreadpool(pool: Ptr);
    fn SetThreadpoolThreadMaximum(pool: Ptr, max: u32);
    fn SetThreadpoolThreadMinimum(pool: Ptr, min: u32) -> i32;
    fn SetThreadpoolStackInformation(pool: Ptr, info: *const [usize; 2]) -> i32;
    fn QueryThreadpoolStackInformation(pool: Ptr, info: *mut [usize; 2]) -> i32;
    fn CreateThreadpoolCleanupGroup() -> Ptr;
    fn CloseThreadpoolCleanupGroup(group: Ptr);
    fn CloseThreadpoolCleanupGroupMembers(group: Ptr, cancel: i32, context: Ptr);
    fn TrySubmitThreadpoolCallback(cb: SimpleCallback, context: Ptr, env: *const Env) -> i32;
    fn CreateThreadpoolWork(cb: WorkCallback, context: Ptr, env: *const Env) -> Ptr;
    fn SubmitThreadpoolWork(work: Ptr);
    fn WaitForThreadpoolWorkCallbacks(work: Ptr, cancel: i32);
    fn CloseThreadpoolWork(work: Ptr);
    fn CreateThreadpoolTimer(cb: WorkCallback, context: Ptr, env: *const Env) -> Ptr;
    fn SetThreadpoolTimer(timer: Ptr, due: *const i64, period: u32, window: u32);
    fn SetThreadpoolTimerEx(timer: Ptr, due: *const i64, period: u32, window: u32) -> i32;
    fn IsThreadpoolTimerSet(timer: Ptr) -> i32;
    fn WaitForThreadpoolTimerCallbacks(timer: Ptr, cancel: i32);
    fn CloseThreadpoolTimer(timer: Ptr);
    fn CreateThreadpoolWait(cb: WaitCallback, context: Ptr, env: *const Env) -> Ptr;
    fn SetThreadpoolWait(wait: Ptr, h: Handle, timeout: *const i64);
    fn SetThreadpoolWaitEx(wait: Ptr, h: Handle, timeout: *const i64, reserved: Ptr) -> i32;
    fn WaitForThreadpoolWaitCallbacks(wait: Ptr, cancel: i32);
    fn CloseThreadpoolWait(wait: Ptr);
    fn CreateThreadpoolIo(h: Handle, cb: IoCallback, context: Ptr, env: *const Env) -> Ptr;
    fn StartThreadpoolIo(io: Ptr);
    fn CancelThreadpoolIo(io: Ptr);
    fn WaitForThreadpoolIoCallbacks(io: Ptr, cancel: i32);
    fn CloseThreadpoolIo(io: Ptr);
    fn CallbackMayRunLong(instance: Ptr) -> i32;
    fn DisassociateCurrentThreadFromCallback(instance: Ptr);
    fn ReleaseSemaphoreWhenCallbackReturns(instance: Ptr, sem: Handle, count: u32);
    fn SetEventWhenCallbackReturns(instance: Ptr, event: Handle);
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtQuerySystemInformation(class: u32, buf: *mut u8, len: u32, ret: *mut u32) -> i32;
}

const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_IO_PENDING: u32 = 997;
const ERROR_OPERATION_ABORTED: u32 = 995;
const INVALID_HANDLE_VALUE: Handle = usize::MAX;

/// TP_CALLBACK_ENVIRON_V3 (version 1 is its first eight fields).
#[repr(C)]
struct Env {
    version: u32,
    pool: Ptr,
    group: Ptr,
    cancel: Option<CancelCallback>,
    race_dll: usize,
    actctx: usize,
    finalization: Option<SimpleCallback>,
    flags: u32,
    priority: u32,
    size: u32,
}

impl Env {
    fn v1(pool: Ptr) -> Env {
        Env {
            version: 1,
            pool,
            group: core::ptr::null_mut(),
            cancel: None,
            race_dll: 0,
            actctx: 0,
            finalization: None,
            flags: 0,
            priority: 0,
            size: 0,
        }
    }

    /// InitializeThreadpoolEnvironment's version 3 (normal priority).
    fn v3(pool: Ptr) -> Env {
        Env { version: 3, priority: 1, size: size_of::<Env>() as u32, ..Env::v1(pool) }
    }

    fn group(self, group: Ptr, cancel: Option<CancelCallback>) -> Env {
        Env { group, cancel, ..self }
    }
}

struct Line {
    buf: [u8; 300],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Self { buf: [0; 300], n: 0 }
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

/// An `info` line: what Windows answers, for the record (not checked).
fn info(what: &str, v: u64) {
    Line::new()
        .s(NAME.as_bytes())
        .s(b": info ")
        .s(what.as_bytes())
        .s(b" ")
        .hex(v)
        .s(b"\r\n")
        .print();
}

/// The interrupt time in 100 ns units: what a due time is counted in.
fn now() -> u64 {
    let mut t = 0;
    // SAFETY: a valid output pointer.
    unsafe { QueryUnbiasedInterruptTime(&mut t) };
    t
}

/// 100 ns units per millisecond.
const MS: u64 = 10_000;
/// Windows' default tick (15.625 ms): how early a due time can be
/// against the interrupt time read before it was set, as the system
/// counts it from the last tick's time.
const TICK: u64 = 156_250;

/// Waits for `h` with no limit of the clock (what comes, comes when the
/// machine gets to it: Windows promises no time), saying every 10 s how
/// long it has waited and for which line. WaitForSingleObject's result.
fn wait_long(h: Handle, line: u32) -> u32 {
    let mut waited = 0;
    loop {
        // SAFETY: a handle of ours.
        match unsafe { WaitForSingleObject(h, 10_000) } {
            WAIT_TIMEOUT => {
                waited += 10;
                Line::new()
                    .s(NAME.as_bytes())
                    .s(b": still waiting (line ")
                    .dec(line.into())
                    .s(b") after ")
                    .dec(waited)
                    .s(b" s\r\n")
                    .print();
            }
            r => return r,
        }
    }
}

/// KTHREAD_STATE Waiting.
const WAITING: u32 = 5;

/// Thread `tid`'s KTHREAD_STATE and KWAIT_REASON as
/// SystemProcessInformation shows them (None: not listed, or the query
/// failed). The x86 build reads WOW64's 32-bit records.
fn thread_state(tid: u32) -> Option<(u32, u32)> {
    const SYSTEM_PROCESS_INFORMATION: u32 = 5;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xc000_0004u32 as i32;
    // Record sizes, and offsets of UniqueProcessId, a thread's
    // UniqueThread and its ThreadState.
    #[cfg(target_pointer_width = "64")]
    const LAYOUT: [usize; 5] = [0x100, 0x50, 0x50, 0x30, 0x44];
    #[cfg(target_pointer_width = "32")]
    const LAYOUT: [usize; 5] = [0xb8, 0x40, 0x44, 0x24, 0x34];
    // WaitReason follows ThreadState.
    let [process_entry, thread_entry, pid_at, tid_at, state_at] = LAYOUT;
    // SAFETY: plain call.
    let pid = unsafe { GetCurrentProcessId() };
    let mut size = 1 << 20;
    loop {
        // SAFETY: a new committed region, ours until freed below.
        let at = unsafe { VirtualAlloc(0, size, 0x3000, 4) };
        if at == 0 {
            return None;
        }
        let mut ret = 0u32;
        // SAFETY: the region, `size` bytes.
        let st = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION,
                at as *mut u8,
                size as u32,
                &mut ret,
            )
        };
        // SAFETY: as above.
        let buf = unsafe { core::slice::from_raw_parts(at as *const u8, size) };
        let read = |at: usize| -> u32 {
            buf.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        };
        let mut found = None;
        let mut rec = 0;
        if st == 0 {
            loop {
                if read(rec + pid_at) == pid {
                    found = (0..read(rec + 4) as usize)
                        .map(|i| rec + process_entry + thread_entry * i)
                        .find(|&t| read(t + tid_at) == tid)
                        .map(|t| (read(t + state_at), read(t + state_at + 4)));
                    break;
                }
                match read(rec) {
                    0 => break,
                    next => rec += next as usize,
                }
            }
        }
        // SAFETY: the region allocated above.
        unsafe { VirtualFree(at, 0, 0x8000) };
        if st == STATUS_INFO_LENGTH_MISMATCH && ret as usize > size {
            size = ret as usize + (1 << 16);
            continue;
        }
        return found;
    }
}

/// The main thread, and whether it is entering the call a held callback
/// waits for (`entering`).
static MAIN_TID: AtomicU32 = AtomicU32::new(0);
static ENTERING: AtomicU32 = AtomicU32::new(0);

/// Runs `call` (on the main thread) with ENTERING set: a callback that
/// must be running while the main thread is in that call
/// (CloseThreadpoolCleanupGroupMembers, WaitForThreadpoolWorkCallbacks)
/// holds in `until_main_waits` until it is.
fn entering<R>(call: impl FnOnce() -> R) -> R {
    ENTERING.store(1, Ordering::SeqCst);
    let r = call();
    ENTERING.store(0, Ordering::SeqCst);
    r
}

/// In a callback: returns once the main thread has said it is entering
/// the call under test and SystemProcessInformation shows it waiting
/// there, however long that takes (a span of the clock, 100 ms here once,
/// promises nothing about another thread having got somewhere). Says
/// every 5 s how long it has held.
fn until_main_waits() {
    let began = now();
    let mut said = began;
    let main = MAIN_TID.load(Ordering::SeqCst);
    loop {
        // Waiting, for a reason (a thread that runs or is ready shows
        // Running or Ready on Windows; gala shows Waiting for every
        // thread and the reason only of one in a wait, Executive (0)
        // otherwise).
        if ENTERING.load(Ordering::SeqCst) != 0
            && thread_state(main).is_some_and(|(state, reason)| state == WAITING && reason != 0)
        {
            return;
        }
        if now() - said >= 5_000 * MS {
            said = now();
            Line::new()
                .s(NAME.as_bytes())
                .s(b": a callback still waits for the main thread to wait in the call under test, after ")
                .dec((said - began) / MS)
                .s(b" ms\r\n")
                .print();
        }
        // SAFETY: plain call.
        unsafe { Sleep(1) };
    }
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        Line::new()
            .s(NAME.as_bytes())
            .s(b": check ")
            .dec(u64::from(self.0))
            .s(b" got ")
            .hex(got)
            .s(b" (line ")
            .dec(u64::from(core::panic::Location::caller().line()))
            .s(b")\r\n")
            .print();
        Err(self.0)
    }

    #[track_caller]
    fn eq(&mut self, got: u32, want: u32) -> Result<(), u32> {
        self.ok(got == want, got.into())
    }

    /// A Win32 call's FALSE (or NULL) and its last error.
    #[track_caller]
    fn fails(&mut self, ret: usize, error: u32) -> Result<(), u32> {
        // SAFETY: reads the thread's last error.
        let e = unsafe { GetLastError() };
        self.ok(ret == 0 && e == error, ((ret as u64) << 32) | u64::from(e))
    }

    /// `h` (not) signaled within `ms`: for what cannot come in any time
    /// (WAIT_TIMEOUT), or a poll (0).
    #[track_caller]
    fn wait(&mut self, h: Handle, ms: u32, want: u32) -> Result<(), u32> {
        // SAFETY: a handle of ours.
        let r = unsafe { WaitForSingleObject(h, ms) };
        self.eq(r, want)
    }

    /// `h` signaled: what must come, waited for with no limit of the
    /// clock (`wait_long`).
    #[track_caller]
    fn comes(&mut self, h: Handle) -> Result<(), u32> {
        let r = wait_long(h, core::panic::Location::caller().line());
        self.eq(r, WAIT_OBJECT_0)
    }

    /// `what` (a timer or a wait's timeout, due `due` after `set`) came
    /// at `fired`, not early: the lower bound Windows promises, less a
    /// tick. How late is the machine's. A failure prints the times.
    #[track_caller]
    fn not_early(&mut self, what: &[u8], set: u64, fired: u64, due: u64) -> Result<(), u32> {
        let after = fired.wrapping_sub(set);
        let ok = fired >= set && after + TICK >= due;
        if !ok {
            Line::new()
                .s(NAME.as_bytes())
                .s(b": ")
                .s(what)
                .s(b" came ")
                .dec(after / 10)
                .s(b" us after it was set, due after ")
                .dec(due / 10)
                .s(b" us (interrupt times ")
                .dec(set)
                .s(b", ")
                .dec(fired)
                .s(b")\r\n")
                .print();
        }
        self.ok(ok, after / MS)
    }
}

fn semaphore(max: i32) -> Handle {
    // SAFETY: plain call.
    unsafe { CreateSemaphoreW(0, 0, max, core::ptr::null()) }
}

fn release(h: Handle, n: i32) {
    // SAFETY: a semaphore of ours.
    unsafe { ReleaseSemaphore(h, n, core::ptr::null_mut()) };
}

fn p<T>(v: &T) -> Ptr {
    (v as *const T).cast_mut().cast()
}

/// What the callbacks saw (each test resets what it uses).
static COUNT: AtomicU32 = AtomicU32::new(0);
static COUNT2: AtomicU32 = AtomicU32::new(0);
static RUNNING: AtomicU32 = AtomicU32::new(0);
static MOST: AtomicU32 = AtomicU32::new(0);
static VALUE: AtomicU32 = AtomicU32::new(0);
static TID: AtomicU32 = AtomicU32::new(0);
static BAD: AtomicU32 = AtomicU32::new(0);
static SEEN: AtomicUsize = AtomicUsize::new(0);

extern "system" fn release_cb(_i: Ptr, sem: Ptr) {
    release(sem as Handle, 1);
}

/// With HOLD set, busy_cb holds until the main thread waits in the call
/// that cancels the rest (`until_main_waits`).
static HOLD: AtomicU32 = AtomicU32::new(0);

/// Counts runs and the most running at once; 30 ms each.
extern "system" fn busy_cb(_i: Ptr, _context: Ptr, _work: Ptr) {
    let now = RUNNING.fetch_add(1, Ordering::SeqCst) + 1;
    MOST.fetch_max(now, Ordering::SeqCst);
    if HOLD.load(Ordering::SeqCst) != 0 {
        until_main_waits();
    }
    // SAFETY: plain call.
    unsafe { Sleep(30) };
    RUNNING.fetch_sub(1, Ordering::SeqCst);
    COUNT.fetch_add(1, Ordering::SeqCst);
}

fn pools(c: &mut Checks) -> Result<(), u32> {
    // SAFETY: the calls under test, with our own objects.
    unsafe {
        // kernel32's test_threadpool: the default pool's work, then a pool.
        COUNT.store(0, Ordering::SeqCst);
        let work = CreateThreadpoolWork(busy_cb, core::ptr::null_mut(), core::ptr::null());
        c.ok(!work.is_null(), 0)?;
        SubmitThreadpoolWork(work);
        WaitForThreadpoolWorkCallbacks(work, 0);
        CloseThreadpoolWork(work);
        c.eq(COUNT.load(Ordering::SeqCst), 1)?;

        let pool = CreateThreadpool(core::ptr::null_mut());
        c.ok(!pool.is_null(), 0)?;
        c.eq(SetThreadpoolThreadMinimum(pool, 2) as u32, 1)?;
        SetThreadpoolThreadMaximum(pool, 4);
        // The stack sizes start as the image's (SizeOfStackReserve and
        // SizeOfStackCommit of the optional header) and are not validated.
        let image = GetModuleHandleW(core::ptr::null());
        let nt = image + (image as *const u8).add(0x3c).cast::<u32>().read_unaligned() as usize;
        let opt = (nt + 24) as *const u8;
        let (reserve, commit) = if cfg!(target_pointer_width = "64") {
            let r = opt.add(72).cast::<u64>().read_unaligned();
            (r as usize, opt.add(80).cast::<u64>().read_unaligned() as usize)
        } else {
            let r = opt.add(72).cast::<u32>().read_unaligned();
            (r as usize, opt.add(76).cast::<u32>().read_unaligned() as usize)
        };
        let mut stack = [0usize; 2];
        c.eq(QueryThreadpoolStackInformation(pool, &mut stack) as u32, 1)?;
        c.ok(stack == [reserve, commit], stack[0] as u64)?;
        if cfg!(target_pointer_width = "64") {
            c.eq(SetThreadpoolStackInformation(pool, &[1, 1]) as u32, 1)?;
            c.eq(QueryThreadpoolStackInformation(pool, &mut stack) as u32, 1)?;
            c.ok(stack == [1, 1], stack[0] as u64)?;
        } else {
            // Not measured: 32-bit Windows refuses these sizes (FALSE),
            // with an error and a rule not known yet: printed.
            SetLastError(0);
            let r = SetThreadpoolStackInformation(pool, &[1, 1]);
            info(
                "SetThreadpoolStackInformation(1, 1) result, error",
                (r as u32 as u64) << 32 | u64::from(GetLastError()),
            );
            c.eq(QueryThreadpoolStackInformation(pool, &mut stack) as u32, 1)?;
            info("then the reserve", stack[0] as u64);
            info("then the commit", stack[1] as u64);
        }
        CloseThreadpool(pool);
    }
    Ok(())
}

fn environments(c: &mut Checks) -> Result<(), u32> {
    let sem = semaphore(1);
    // SAFETY: the calls under test, with our own objects.
    unsafe {
        let pool = CreateThreadpool(core::ptr::null_mut());
        c.ok(!pool.is_null(), 0)?;
        // test_tp_simple: the default pool through a version 1
        // environment, the new pool, version 3's three priorities.
        let env = Env::v1(core::ptr::null_mut());
        c.eq(TrySubmitThreadpoolCallback(release_cb, sem as Ptr, &env) as u32, 1)?;
        c.comes(sem)?;
        let env = Env::v1(pool);
        c.eq(TrySubmitThreadpoolCallback(release_cb, sem as Ptr, &env) as u32, 1)?;
        c.comes(sem)?;
        for priority in 0..3 {
            let env = Env { priority, ..Env::v3(pool) };
            c.eq(TrySubmitThreadpoolCallback(release_cb, sem as Ptr, &env) as u32, 1)?;
            c.comes(sem)?;
        }
        let env = Env { priority: 10, ..Env::v3(pool) };
        SetLastError(0);
        c.fails(
            TrySubmitThreadpoolCallback(release_cb, sem as Ptr, &env) as usize,
            ERROR_INVALID_PARAMETER,
        )?;
        c.wait(sem, 50, WAIT_TIMEOUT)?;
        // An unknown version is accepted (Windows; Wine's test_tp_simple
        // expects ntdll's TpSimpleTryPost to refuse it).
        let env = Env { version: 9999, ..Env::v1(pool) };
        c.eq(TrySubmitThreadpoolCallback(release_cb, sem as Ptr, &env) as u32, 1)?;
        c.comes(sem)?;
        // Not measured: whether such a version's priority is read.
        let env = Env { version: 9999, priority: 10, ..Env::v1(pool) };
        SetLastError(0);
        let r = TrySubmitThreadpoolCallback(release_cb, sem as Ptr, &env);
        info(
            "TrySubmitThreadpoolCallback(version 9999, priority 10) result, error",
            (r as u32 as u64) << 32 | u64::from(GetLastError()),
        );
        if r != 0 {
            c.comes(sem)?;
        }
        // Not measured: an object made with such an environment.
        SetLastError(0);
        let work = CreateThreadpoolWork(busy_cb, core::ptr::null_mut(), &env);
        info("CreateThreadpoolWork(version 9999) error", u64::from(GetLastError()));
        if !work.is_null() {
            CloseThreadpoolWork(work);
        }
        CloseThreadpool(pool);
        CloseHandle(sem);
    }
    Ok(())
}

extern "system" fn may_run_long_cb(instance: Ptr, sem: Ptr) {
    // SAFETY: the instance of this callback.
    VALUE.store(unsafe { CallbackMayRunLong(instance) } as u32, Ordering::SeqCst);
    // SAFETY: plain call.
    SEEN.store(unsafe { GetLastError() } as usize, Ordering::SeqCst);
    release(sem as Handle, 1);
}

extern "system" fn describe_cb(_instance: Ptr, sem: Ptr) {
    let mut text: *mut u16 = core::ptr::null_mut();
    // SAFETY: our thread; the result is LocalAlloc'ed.
    unsafe {
        let hr = GetThreadDescription(GetCurrentThread(), &mut text);
        SEEN.store(hr as u32 as usize, Ordering::SeqCst);
        if hr >= 0 && !text.is_null() {
            let mut n = 0;
            while *text.add(n) != 0 {
                n += 1;
            }
            VALUE.store(n as u32, Ordering::SeqCst);
            LocalFree(text.cast());
        }
    }
    release(sem as Handle, 1);
}

/// A pool of one thread runs one callback at a time.
fn one_thread(c: &mut Checks) -> Result<(), u32> {
    let sem = semaphore(1);
    // SAFETY: the calls under test, with our own objects.
    unsafe {
        let pool = CreateThreadpool(core::ptr::null_mut());
        SetThreadpoolThreadMaximum(pool, 1);
        // test_tp_work: five posts, five runs, never two at once.
        let env = Env::v3(pool);
        let work = CreateThreadpoolWork(busy_cb, core::ptr::null_mut(), &env);
        c.ok(!work.is_null(), 0)?;
        COUNT.store(0, Ordering::SeqCst);
        MOST.store(0, Ordering::SeqCst);
        for _ in 0..5 {
            SubmitThreadpoolWork(work);
        }
        WaitForThreadpoolWorkCallbacks(work, 0);
        c.eq(COUNT.load(Ordering::SeqCst), 5)?;
        c.eq(MOST.load(Ordering::SeqCst), 1)?;
        // Ten more, cancelled: fewer run. The first holds until this
        // thread waits in WaitForThreadpoolWorkCallbacks, which has
        // cancelled the others by then.
        COUNT.store(0, Ordering::SeqCst);
        HOLD.store(1, Ordering::SeqCst);
        for _ in 0..10 {
            SubmitThreadpoolWork(work);
        }
        entering(|| WaitForThreadpoolWorkCallbacks(work, 1));
        HOLD.store(0, Ordering::SeqCst);
        c.ok(COUNT.load(Ordering::SeqCst) < 10, COUNT.load(Ordering::SeqCst).into())?;
        CloseThreadpoolWork(work);
        // test_tp_group_cancel: no other thread for a long callback.
        VALUE.store(7, Ordering::SeqCst);
        c.eq(TrySubmitThreadpoolCallback(may_run_long_cb, sem as Ptr, &env) as u32, 1)?;
        c.comes(sem)?;
        c.eq(VALUE.load(Ordering::SeqCst), 0)?;
        info("CallbackMayRunLong at the maximum: error", SEEN.load(Ordering::SeqCst) as u64);
        // Not measured: the default pool's answer, a pool thread's name.
        VALUE.store(7, Ordering::SeqCst);
        TrySubmitThreadpoolCallback(may_run_long_cb, sem as Ptr, core::ptr::null());
        c.comes(sem)?;
        info("CallbackMayRunLong in the default pool", VALUE.load(Ordering::SeqCst).into());
        VALUE.store(0, Ordering::SeqCst);
        TrySubmitThreadpoolCallback(describe_cb, sem as Ptr, &env);
        c.comes(sem)?;
        info("pool thread description length", VALUE.load(Ordering::SeqCst).into());
        info("pool thread GetThreadDescription", SEEN.load(Ordering::SeqCst) as u64);
        CloseThreadpool(pool);
        CloseHandle(sem);
    }
    Ok(())
}

/// test_tp_group_wait's callbacks: signal, hold until the main thread
/// waits in CloseThreadpoolCleanupGroupMembers, close their own object.
extern "system" fn work_close_cb(_i: Ptr, sem: Ptr, work: Ptr) {
    release(sem as Handle, 1);
    // SAFETY: plain calls; the object of this callback.
    unsafe {
        until_main_waits();
        CloseThreadpoolWork(work);
    }
}

extern "system" fn timer_close_cb(_i: Ptr, sem: Ptr, timer: Ptr) {
    release(sem as Handle, 1);
    // SAFETY: plain calls; the object of this callback.
    unsafe {
        until_main_waits();
        CloseThreadpoolTimer(timer);
    }
}

extern "system" fn wait_close_cb(_i: Ptr, sem: Ptr, wait: Ptr, _result: u32) {
    release(sem as Handle, 1);
    // SAFETY: plain calls; the object of this callback.
    unsafe {
        until_main_waits();
        CloseThreadpoolWait(wait);
    }
}

extern "system" fn unexpected_simple(_i: Ptr, _c: Ptr) {
    BAD.fetch_add(1, Ordering::SeqCst);
}

extern "system" fn unexpected_work(_i: Ptr, _c: Ptr, _o: Ptr) {
    BAD.fetch_add(1, Ordering::SeqCst);
}

extern "system" fn unexpected_wait(_i: Ptr, _c: Ptr, _o: Ptr, _r: u32) {
    BAD.fetch_add(1, Ordering::SeqCst);
}

extern "system" fn unexpected_cancel(_o: Ptr, _c: Ptr) {
    BAD.fetch_add(1, Ordering::SeqCst);
}

/// Holds the one thread: no long callback possible, then waits for the
/// four cancel callbacks.
extern "system" fn hold_cb(instance: Ptr, sems: Ptr) {
    let sems = sems.cast::<[Handle; 2]>();
    // SAFETY: the instance of this callback; the caller's semaphores.
    unsafe {
        VALUE.store(CallbackMayRunLong(instance) as u32, Ordering::SeqCst);
        release((*sems)[1], 1);
        for _ in 0..4 {
            if wait_long((*sems)[0], line!()) != WAIT_OBJECT_0 {
                BAD.fetch_add(0x100, Ordering::SeqCst);
            }
        }
        release((*sems)[1], 1);
    }
}

/// A cancel callback: the object's context is 0xdeadbeef.
extern "system" fn cancel_release_cb(object: Ptr, sems: Ptr) {
    // SAFETY: plain call.
    TID.store(unsafe { GetCurrentThreadId() }, Ordering::SeqCst);
    if object as usize != 0xdead_beef {
        BAD.fetch_add(0x10000, Ordering::SeqCst);
    }
    // SAFETY: the caller's semaphores.
    release(unsafe { (*sems.cast::<[Handle; 2]>())[0] }, 1);
}

/// A cancel callback: the object's context is the cleanup context.
extern "system" fn cancel_release2_cb(object: Ptr, sems: Ptr) {
    // SAFETY: plain call.
    TID.store(unsafe { GetCurrentThreadId() }, Ordering::SeqCst);
    if object != sems {
        BAD.fetch_add(0x10000, Ordering::SeqCst);
    }
    // SAFETY: the caller's semaphores.
    release(unsafe { (*sems.cast::<[Handle; 2]>())[0] }, 1);
}

extern "system" fn cancel_count_cb(_object: Ptr, counter: Ptr) {
    // SAFETY: plain call.
    TID.store(unsafe { GetCurrentThreadId() }, Ordering::SeqCst);
    // SAFETY: the caller's counter.
    unsafe { (*counter.cast::<AtomicU32>()).fetch_add(1, Ordering::SeqCst) };
}

/// Signals, holds until the main thread waits in
/// CloseThreadpoolCleanupGroupMembers, then its wait must time out: the
/// cancel callbacks come after it returns.
extern "system" fn work_cancel_cb(_i: Ptr, sems: Ptr, _work: Ptr) {
    // SAFETY: the caller's semaphores.
    unsafe {
        let sems = sems.cast::<[Handle; 2]>();
        release((*sems)[1], 1);
        until_main_waits();
        VALUE.store(WaitForSingleObject((*sems)[0], 200), Ordering::SeqCst);
    }
}

extern "system" fn simple_close_cb(_i: Ptr, sem: Ptr) {
    release(sem as Handle, 1);
    until_main_waits();
}

fn groups(c: &mut Checks) -> Result<(), u32> {
    let sems = [semaphore(4), semaphore(1)];
    let sem = sems[1];
    // SAFETY: the calls under test, with our own objects.
    unsafe {
        let me = GetCurrentThreadId();
        let pool = CreateThreadpool(core::ptr::null_mut());
        let group = CreateThreadpoolCleanupGroup();
        c.ok(!group.is_null(), 0)?;
        // test_tp_group_wait: objects closed by their own callbacks while
        // the members are closed.
        let env = Env::v3(pool).group(group, None);
        let work = CreateThreadpoolWork(work_close_cb, sem as Ptr, &env);
        c.ok(!work.is_null(), 0)?;
        SubmitThreadpoolWork(work);
        c.comes(sem)?;
        entering(|| CloseThreadpoolCleanupGroupMembers(group, 0, core::ptr::null_mut()));
        let timer = CreateThreadpoolTimer(timer_close_cb, sem as Ptr, &env);
        c.ok(!timer.is_null(), 0)?;
        SetThreadpoolTimer(timer, &0, 0, 0);
        c.comes(sem)?;
        entering(|| CloseThreadpoolCleanupGroupMembers(group, 0, core::ptr::null_mut()));
        let wait = CreateThreadpoolWait(wait_close_cb, sem as Ptr, &env);
        c.ok(!wait.is_null(), 0)?;
        SetThreadpoolWait(wait, INVALID_HANDLE_VALUE, &0);
        c.comes(sem)?;
        entering(|| CloseThreadpoolCleanupGroupMembers(group, 0, core::ptr::null_mut()));
        // Without cancellation the members' queued callbacks run first.
        COUNT.store(0, Ordering::SeqCst);
        let work = CreateThreadpoolWork(busy_cb, core::ptr::null_mut(), &env);
        for _ in 0..3 {
            SubmitThreadpoolWork(work);
        }
        entering(|| CloseThreadpoolCleanupGroupMembers(group, 0, core::ptr::null_mut()));
        c.eq(COUNT.load(Ordering::SeqCst), 3)?;

        CloseThreadpool(pool);
        // test_tp_group_cancel on a pool of one thread, held by a
        // callback outside the group.
        let pool = CreateThreadpool(core::ptr::null_mut());
        SetThreadpoolThreadMaximum(pool, 1);
        BAD.store(0, Ordering::SeqCst);
        let env = Env::v3(pool);
        c.eq(TrySubmitThreadpoolCallback(hold_cb, p(&sems), &env) as u32, 1)?;
        c.comes(sem)?;
        c.eq(VALUE.load(Ordering::SeqCst), 0)?;
        let env = Env::v3(pool).group(group, Some(cancel_release_cb));
        let context = 0xdead_beef as Ptr;
        c.eq(TrySubmitThreadpoolCallback(unexpected_simple, context, &env) as u32, 1)?;
        c.ok(!CreateThreadpoolWork(unexpected_work, context, &env).is_null(), 0)?;
        c.ok(!CreateThreadpoolTimer(unexpected_work, context, &env).is_null(), 0)?;
        c.ok(!CreateThreadpoolWait(unexpected_wait, context, &env).is_null(), 0)?;
        TID.store(0, Ordering::SeqCst);
        entering(|| CloseThreadpoolCleanupGroupMembers(group, 1, p(&sems)));
        c.comes(sem)?;
        c.eq(TID.load(Ordering::SeqCst), me)?;
        c.eq(BAD.load(Ordering::SeqCst), 0)?;

        // The cancel callback comes after the running callback returned.
        let env = Env::v3(pool).group(group, Some(cancel_release2_cb));
        let work = CreateThreadpoolWork(work_cancel_cb, p(&sems), &env);
        c.ok(!work.is_null(), 0)?;
        VALUE.store(7, Ordering::SeqCst);
        SubmitThreadpoolWork(work);
        SubmitThreadpoolWork(work);
        c.comes(sem)?;
        TID.store(0, Ordering::SeqCst);
        entering(|| CloseThreadpoolCleanupGroupMembers(group, 1, p(&sems)));
        c.comes(sems[0])?;
        c.eq(TID.load(Ordering::SeqCst), me)?;
        c.eq(VALUE.load(Ordering::SeqCst), WAIT_TIMEOUT)?;
        c.eq(BAD.load(Ordering::SeqCst), 0)?;

        // No cancel callback for an object its callback closed, nor for a
        // simple callback that ran.
        let env = Env::v3(pool).group(group, Some(unexpected_cancel));
        let work = CreateThreadpoolWork(work_close_cb, sem as Ptr, &env);
        SubmitThreadpoolWork(work);
        c.comes(sem)?;
        entering(|| CloseThreadpoolCleanupGroupMembers(group, 1, core::ptr::null_mut()));
        c.eq(TrySubmitThreadpoolCallback(simple_close_cb, sem as Ptr, &env) as u32, 1)?;
        c.comes(sem)?;
        entering(|| CloseThreadpoolCleanupGroupMembers(group, 1, p(&sems)));
        c.eq(BAD.load(Ordering::SeqCst), 0)?;

        // One cancel callback for an object with many queued callbacks.
        let counter = AtomicU32::new(0);
        let env = Env::v3(pool).group(group, Some(cancel_count_cb));
        COUNT.store(0, Ordering::SeqCst);
        let work = CreateThreadpoolWork(busy_cb, core::ptr::null_mut(), &env);
        HOLD.store(1, Ordering::SeqCst);
        for _ in 0..10 {
            SubmitThreadpoolWork(work);
        }
        TID.store(0, Ordering::SeqCst);
        entering(|| CloseThreadpoolCleanupGroupMembers(group, 1, p(&counter)));
        HOLD.store(0, Ordering::SeqCst);
        c.ok(COUNT.load(Ordering::SeqCst) < 10, COUNT.load(Ordering::SeqCst).into())?;
        c.eq(counter.load(Ordering::SeqCst), 1)?;
        c.eq(TID.load(Ordering::SeqCst), me)?;

        CloseThreadpoolCleanupGroup(group);
        CloseThreadpool(pool);
        CloseHandle(sems[0]);
        CloseHandle(sems[1]);
    }
    Ok(())
}

extern "system" fn semaphore_on_return_cb(instance: Ptr, sems: Ptr) {
    // SAFETY: the instance of this callback; the caller's semaphores.
    unsafe { ReleaseSemaphoreWhenCallbackReturns(instance, (*sems.cast::<[Handle; 2]>())[0], 1) };
}

extern "system" fn finalization_cb(_instance: Ptr, sems: Ptr) {
    // SAFETY: the caller's semaphores.
    release(unsafe { (*sems.cast::<[Handle; 2]>())[1] }, 1);
}

extern "system" fn event_on_return_cb(instance: Ptr, event: Ptr, _work: Ptr) {
    // SAFETY: the instance of this callback.
    unsafe { SetEventWhenCallbackReturns(instance, event as Handle) };
}

/// Disassociates, then waits for the main thread's release (or, with
/// COUNT2 set, expects none within 100 ms).
extern "system" fn disassociate_cb(instance: Ptr, sems: Ptr, _work: Ptr) {
    // SAFETY: the instance of this callback; the caller's semaphores.
    unsafe {
        let sems = sems.cast::<[Handle; 2]>();
        DisassociateCurrentThreadFromCallback(instance);
        // In a group the main thread releases only after closing the
        // members, which waits for this callback: the 100 ms run out
        // whatever the machine's speed. Alone it releases after
        // WaitForThreadpoolWorkCallbacks returned: that comes.
        let r = if COUNT2.load(Ordering::SeqCst) != 0 {
            WaitForSingleObject((*sems)[0], 100)
        } else {
            wait_long((*sems)[0], line!())
        };
        VALUE.store(r, Ordering::SeqCst);
        release((*sems)[1], 1);
    }
}

fn instances(c: &mut Checks) -> Result<(), u32> {
    let sems = [semaphore(1), semaphore(1)];
    // SAFETY: the calls under test, with our own objects.
    unsafe {
        let pool = CreateThreadpool(core::ptr::null_mut());
        // test_tp_instance.
        let env = Env::v3(pool);
        c.eq(TrySubmitThreadpoolCallback(semaphore_on_return_cb, p(&sems), &env) as u32, 1)?;
        c.comes(sems[0])?;
        let env = Env { finalization: Some(finalization_cb), ..Env::v3(pool) };
        c.eq(TrySubmitThreadpoolCallback(semaphore_on_return_cb, p(&sems), &env) as u32, 1)?;
        c.comes(sems[0])?;
        c.comes(sems[1])?;
        let event = CreateEventW(0, 1, 0, core::ptr::null());
        let work = CreateThreadpoolWork(event_on_return_cb, event as Ptr, &Env::v3(pool));
        SubmitThreadpoolWork(work);
        WaitForThreadpoolWorkCallbacks(work, 0);
        c.wait(event, 0, WAIT_OBJECT_0)?;
        CloseThreadpoolWork(work);
        CloseHandle(event);

        // test_tp_disassociate: WaitForThreadpoolWorkCallbacks returns
        // while the disassociated callback still waits.
        COUNT2.store(0, Ordering::SeqCst);
        let work = CreateThreadpoolWork(disassociate_cb, p(&sems), &Env::v3(pool));
        SubmitThreadpoolWork(work);
        WaitForThreadpoolWorkCallbacks(work, 0);
        c.wait(sems[1], 100, WAIT_TIMEOUT)?;
        release(sems[0], 1);
        c.comes(sems[1])?;
        c.eq(VALUE.load(Ordering::SeqCst), WAIT_OBJECT_0)?;
        CloseThreadpoolWork(work);
        // In a cleanup group, closing the members waits for it.
        let group = CreateThreadpoolCleanupGroup();
        COUNT2.store(1, Ordering::SeqCst);
        let env = Env::v3(pool).group(group, None);
        let work = CreateThreadpoolWork(disassociate_cb, p(&sems), &env);
        SubmitThreadpoolWork(work);
        entering(|| CloseThreadpoolCleanupGroupMembers(group, 0, core::ptr::null_mut()));
        release(sems[0], 1);
        c.comes(sems[1])?;
        c.eq(VALUE.load(Ordering::SeqCst), WAIT_TIMEOUT)?;
        c.comes(sems[0])?;
        CloseThreadpoolCleanupGroup(group);
        CloseThreadpool(pool);
        CloseHandle(sems[0]);
        CloseHandle(sems[1]);
    }
    Ok(())
}

/// When timer_cb ran (the interrupt time), by run since FIRES was reset.
static FIRES: AtomicUsize = AtomicUsize::new(0);
static FIRED: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

extern "system" fn timer_cb(_i: Ptr, sem: Ptr, _timer: Ptr) {
    let n = FIRES.fetch_add(1, Ordering::SeqCst);
    if let Some(at) = FIRED.get(n) {
        at.store(now(), Ordering::SeqCst);
    }
    release(sem as Handle, 1);
}

fn fired(n: usize) -> u64 {
    FIRED[n].load(Ordering::SeqCst)
}

fn timers(c: &mut Checks) -> Result<(), u32> {
    let sem = semaphore(3);
    // SAFETY: the calls under test, with our own objects.
    unsafe {
        let pool = CreateThreadpool(core::ptr::null_mut());
        let env = Env::v3(pool);
        let timer = CreateThreadpoolTimer(timer_cb, sem as Ptr, &env);
        c.ok(!timer.is_null(), 0)?;
        c.eq(IsThreadpoolTimerSet(timer) as u32, 0)?;
        // Relative: not before its 200 ms (when after them is the
        // machine's: a window of the clock is no promise of Windows'); still
        // set once it fired.
        FIRES.store(0, Ordering::SeqCst);
        let set = now();
        SetThreadpoolTimer(timer, &(-200 * 10_000), 0, 0);
        c.eq(IsThreadpoolTimerSet(timer) as u32, 1)?;
        WaitForThreadpoolTimerCallbacks(timer, 0);
        c.comes(sem)?;
        c.not_early(b"a relative 200 ms timer", set, fired(0), 200 * MS)?;
        c.eq(IsThreadpoolTimerSet(timer) as u32, 1)?;
        // Absolute.
        FIRES.store(0, Ordering::SeqCst);
        let set = now();
        let mut system = 0i64;
        GetSystemTimeAsFileTime(&mut system);
        SetThreadpoolTimer(timer, &(system + 200 * 10_000), 0, 0);
        c.eq(IsThreadpoolTimerSet(timer) as u32, 1)?;
        c.comes(sem)?;
        c.not_early(b"an absolute timer 200 ms ahead", set, fired(0), 200 * MS)?;
        c.eq(IsThreadpoolTimerSet(timer) as u32, 1)?;
        // Zero: at once.
        SetThreadpoolTimer(timer, &0, 0, 0);
        c.eq(IsThreadpoolTimerSet(timer) as u32, 1)?;
        c.comes(sem)?;
        SetThreadpoolTimer(timer, core::ptr::null(), 0, 0);
        c.eq(IsThreadpoolTimerSet(timer) as u32, 0)?;
        WaitForThreadpoolTimerCallbacks(timer, 1);
        // Periodic: three times, each not before its 200 ms more (about
        // 600 ms for the three on an idle machine: printed).
        FIRES.store(0, Ordering::SeqCst);
        let set = now();
        SetThreadpoolTimer(timer, &(-200 * 10_000), 200, 0);
        for n in 0..3 {
            c.comes(sem)?;
            c.not_early(b"a 200 ms period", set, fired(n), 200 * MS * (n as u64 + 1))?;
        }
        info("three periods of 200 ms took (ms)", (fired(2) - set) / MS);
        SetThreadpoolTimer(timer, core::ptr::null(), 0, 0);
        c.eq(IsThreadpoolTimerSet(timer) as u32, 0)?;
        WaitForThreadpoolTimerCallbacks(timer, 1);
        // SetThreadpoolTimerEx: whether it was set.
        c.eq(SetThreadpoolTimerEx(timer, &(-200 * 10_000), 200, 0) as u32, 0)?;
        c.eq(IsThreadpoolTimerSet(timer) as u32, 1)?;
        c.eq(SetThreadpoolTimerEx(timer, core::ptr::null(), 0, 0) as u32, 1)?;
        c.eq(IsThreadpoolTimerSet(timer) as u32, 0)?;
        WaitForThreadpoolTimerCallbacks(timer, 1);
        CloseThreadpoolTimer(timer);
        CloseThreadpool(pool);
        // Drain what a cancelled period may have left.
        while WaitForSingleObject(sem, 0) == WAIT_OBJECT_0 {}
        CloseHandle(sem);
    }
    Ok(())
}

/// When wait_cb last ran (the interrupt time).
static WAIT_FIRED: AtomicU64 = AtomicU64::new(0);

/// test_tp_wait's callback: 1 per WAIT_OBJECT_0, 0x10000 per timeout.
extern "system" fn wait_cb(_i: Ptr, sem: Ptr, _wait: Ptr, result: u32) {
    match result {
        WAIT_OBJECT_0 => COUNT.fetch_add(1, Ordering::SeqCst),
        WAIT_TIMEOUT => COUNT.fetch_add(0x10000, Ordering::SeqCst),
        _ => BAD.fetch_add(1, Ordering::SeqCst),
    };
    WAIT_FIRED.store(now(), Ordering::SeqCst);
    release(sem as Handle, 1);
}

fn waits(c: &mut Checks) -> Result<(), u32> {
    let done = semaphore(2);
    let mut sem = semaphore(1);
    // SAFETY: the calls under test, with our own objects.
    unsafe {
        let pool = CreateThreadpool(core::ptr::null_mut());
        let env = Env::v3(pool);
        let wait1 = CreateThreadpoolWait(wait_cb, done as Ptr, &env);
        let wait2 = CreateThreadpoolWait(wait_cb, done as Ptr, &env);
        c.ok(!wait1.is_null() && !wait2.is_null(), 0)?;
        BAD.store(0, Ordering::SeqCst);
        // Signaled: the wait takes the count.
        COUNT.store(0, Ordering::SeqCst);
        SetThreadpoolWait(wait1, sem, core::ptr::null());
        release(sem, 1);
        c.comes(done)?;
        c.eq(COUNT.load(Ordering::SeqCst), 1)?;
        c.wait(sem, 0, WAIT_TIMEOUT)?;
        // A relative timeout: WAIT_TIMEOUT, not before its 200 ms.
        COUNT.store(0, Ordering::SeqCst);
        let set = now();
        SetThreadpoolWait(wait1, sem, &(-200 * 10_000));
        c.comes(done)?;
        c.eq(COUNT.load(Ordering::SeqCst), 0x10000)?;
        c.not_early(
            b"a wait's relative 200 ms timeout",
            set,
            WAIT_FIRED.load(Ordering::SeqCst),
            200 * MS,
        )?;
        // An absolute timeout: the same.
        COUNT.store(0, Ordering::SeqCst);
        let set = now();
        let mut system = 0i64;
        GetSystemTimeAsFileTime(&mut system);
        SetThreadpoolWait(wait1, sem, &(system + 200 * 10_000));
        c.comes(done)?;
        c.eq(COUNT.load(Ordering::SeqCst), 0x10000)?;
        c.not_early(
            b"a wait's absolute timeout 200 ms ahead",
            set,
            WAIT_FIRED.load(Ordering::SeqCst),
            200 * MS,
        )?;
        // An absolute timeout, signaled first: WAIT_OBJECT_0, the count
        // taken. Signaled straight away; should the machine hold this
        // thread past the due time first, the timeout comes first
        // (Windows' answer too), the count stays, and the times on each
        // side say it did.
        COUNT.store(0, Ordering::SeqCst);
        let set = now();
        GetSystemTimeAsFileTime(&mut system);
        SetThreadpoolWait(wait1, sem, &(system + 200 * 10_000));
        release(sem, 1);
        let released = now();
        c.comes(done)?;
        if COUNT.load(Ordering::SeqCst) == 1 {
            c.wait(sem, 0, WAIT_TIMEOUT)?;
        } else {
            info("the timeout came before the release (ms after set)", (released - set) / MS);
            c.eq(COUNT.load(Ordering::SeqCst), 0x10000)?;
            c.ok(released - set + TICK >= 200 * MS, (released - set) / MS)?;
            c.wait(sem, 0, WAIT_OBJECT_0)?;
        }
        // A zero timeout fires at once.
        COUNT.store(0, Ordering::SeqCst);
        SetThreadpoolWait(wait1, sem, &0);
        c.comes(done)?;
        c.eq(COUNT.load(Ordering::SeqCst), 0x10000)?;
        // A NULL handle stops the wait (the timeout argument unused): a
        // release once the call has returned is not taken, with no pause
        // between the two (Windows' change is done when the call returns).
        SetThreadpoolWait(wait1, sem, core::ptr::null());
        c.wait(done, 100, WAIT_TIMEOUT)?;
        SetThreadpoolWait(wait1, 0, 0xdead_beef as *const i64);
        release(sem, 1);
        c.wait(done, 100, WAIT_TIMEOUT)?;
        c.wait(sem, 0, WAIT_OBJECT_0)?;
        // INVALID_HANDLE_VALUE (the process) with a zero timeout.
        SetThreadpoolWait(wait1, INVALID_HANDLE_VALUE, &0);
        c.comes(done)?;
        // Two waits on one semaphore released once: one callback (whether
        // the waits have begun when it is released or not).
        CloseHandle(sem);
        sem = semaphore(2);
        COUNT.store(0, Ordering::SeqCst);
        SetThreadpoolWait(wait1, sem, core::ptr::null());
        SetThreadpoolWait(wait2, sem, core::ptr::null());
        release(sem, 1);
        c.comes(done)?;
        c.wait(done, 100, WAIT_TIMEOUT)?;
        c.wait(sem, 0, WAIT_TIMEOUT)?;
        // ... and released twice: two.
        release(sem, 1);
        c.comes(done)?;
        c.eq(COUNT.load(Ordering::SeqCst), 2)?;
        // A wait goes on while another wait's settings change many times
        // (each change ends the wait the last one began).
        let event = CreateEventW(0, 1, 0, core::ptr::null());
        COUNT.store(0, Ordering::SeqCst);
        SetThreadpoolWait(wait2, sem, core::ptr::null());
        for _ in 0..2000 {
            SetThreadpoolWait(wait1, event, core::ptr::null());
            SetThreadpoolWait(wait1, 0, core::ptr::null());
        }
        release(sem, 1);
        c.comes(done)?;
        c.eq(COUNT.load(Ordering::SeqCst), 1)?;
        // Not measured: whether a wait that is over holds a handle.
        let mut before = 0u32;
        GetProcessHandleCount(GetCurrentProcess(), &mut before);
        SetThreadpoolWait(wait1, event, core::ptr::null());
        SetEvent(event);
        c.comes(done)?;
        WaitForThreadpoolWaitCallbacks(wait1, 0);
        let mut after = 0u32;
        GetProcessHandleCount(GetCurrentProcess(), &mut after);
        info(
            "handles after a wait fired, less before it was set",
            u64::from(after.wrapping_sub(before)),
        );
        CloseHandle(event);
        // test_tp_wait_early_closure: a handle closed after
        // SetThreadpoolWait is still waited on.
        let timer = CreateWaitableTimerW(0, 1, core::ptr::null());
        SetWaitableTimer(timer, &(-100 * 10_000), 0, 0, 0, 0);
        COUNT.store(0, Ordering::SeqCst);
        SetThreadpoolWait(wait1, timer, core::ptr::null());
        CloseHandle(timer);
        c.comes(done)?;
        c.eq(COUNT.load(Ordering::SeqCst), 1)?;
        // SetThreadpoolWaitEx: TRUE when it stopped a pending wait.
        SetThreadpoolWait(wait1, sem, core::ptr::null());
        c.eq(SetThreadpoolWaitEx(wait1, 0, core::ptr::null(), core::ptr::null_mut()) as u32, 1)?;
        c.eq(SetThreadpoolWaitEx(wait1, 0, core::ptr::null(), core::ptr::null_mut()) as u32, 0)?;
        WaitForThreadpoolWaitCallbacks(wait1, 1);
        WaitForThreadpoolWaitCallbacks(wait2, 1);
        c.eq(BAD.load(Ordering::SeqCst), 0)?;
        CloseThreadpoolWait(wait1);
        CloseThreadpoolWait(wait2);
        CloseThreadpool(pool);
        CloseHandle(sem);
        CloseHandle(done);
    }
    Ok(())
}

/// What the I/O callback saw.
struct IoSeen {
    count: AtomicU32,
    overlapped: AtomicUsize,
    result: AtomicU32,
    bytes: AtomicUsize,
    io: AtomicUsize,
}

extern "system" fn io_cb(_i: Ptr, seen: Ptr, ov: Ptr, result: u32, bytes: usize, io: Ptr) {
    // SAFETY: the caller's record.
    let seen = unsafe { &*seen.cast::<IoSeen>() };
    seen.overlapped.store(ov as usize, Ordering::SeqCst);
    seen.result.store(result, Ordering::SeqCst);
    seen.bytes.store(bytes, Ordering::SeqCst);
    seen.io.store(io as usize, Ordering::SeqCst);
    seen.count.fetch_add(1, Ordering::SeqCst);
}

/// OVERLAPPED.
#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: Handle,
}

fn wide<const N: usize>(s: &[u8]) -> [u16; N] {
    let mut w = [0u16; N];
    for (i, &b) in s.iter().enumerate() {
        w[i] = u16::from(b);
    }
    w
}

fn io(c: &mut Checks) -> Result<(), u32> {
    const PIPE_ACCESS_DUPLEX: u32 = 3;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    let name: [u16; 40] = wide(b"\\\\.\\pipe\\gala_threadpool_test");
    let seen = IoSeen {
        count: AtomicU32::new(0),
        overlapped: AtomicUsize::new(0),
        result: AtomicU32::new(7),
        bytes: AtomicUsize::new(7),
        io: AtomicUsize::new(0),
    };
    // SAFETY: the calls under test, with our own objects and buffers.
    unsafe {
        let pool = CreateThreadpool(core::ptr::null_mut());
        let server = CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            0,
            1,
            1024,
            1024,
            0,
            0,
        );
        c.ok(server != INVALID_HANDLE_VALUE, GetLastError().into())?;
        let client = CreateFileW(name.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, 0, 3, 0, 0);
        c.ok(client != INVALID_HANDLE_VALUE, GetLastError().into())?;
        let io = CreateThreadpoolIo(server, io_cb, p(&seen), &Env::v3(pool));
        c.ok(!io.is_null(), GetLastError().into())?;
        WaitForThreadpoolIoCallbacks(io, 0);
        let event = CreateEventW(0, 1, 0, core::ptr::null());
        let mut ov = Overlapped { internal: 0, internal_high: 0, offset: 0, offset_high: 0, event };
        let mut ov2 =
            Overlapped { internal: 0, internal_high: 0, offset: 0, offset_high: 0, event: 0 };
        let (mut a, mut b) = ([0u8; 1], [0u8; 1]);
        let mut n = 0u32;
        // One read, completed by the client's write.
        StartThreadpoolIo(io);
        SetLastError(0);
        c.fails(
            ReadFile(server, a.as_mut_ptr(), 1, core::ptr::null_mut(), (&raw mut ov) as usize)
                as usize,
            ERROR_IO_PENDING,
        )?;
        c.eq(WriteFile(client, b"x".as_ptr(), 1, &mut n, 0) as u32, 1)?;
        WaitForThreadpoolIoCallbacks(io, 0);
        c.eq(seen.count.load(Ordering::SeqCst), 1)?;
        c.ok(seen.overlapped.load(Ordering::SeqCst) == (&raw const ov) as usize, 0)?;
        c.eq(seen.result.load(Ordering::SeqCst), 0)?;
        c.eq(seen.bytes.load(Ordering::SeqCst) as u32, 1)?;
        c.ok(seen.io.load(Ordering::SeqCst) == io as usize, 0)?;
        // Two at once.
        seen.count.store(0, Ordering::SeqCst);
        StartThreadpoolIo(io);
        StartThreadpoolIo(io);
        c.fails(
            ReadFile(server, a.as_mut_ptr(), 1, core::ptr::null_mut(), (&raw mut ov) as usize)
                as usize,
            ERROR_IO_PENDING,
        )?;
        c.fails(
            ReadFile(server, b.as_mut_ptr(), 1, core::ptr::null_mut(), (&raw mut ov2) as usize)
                as usize,
            ERROR_IO_PENDING,
        )?;
        c.eq(WriteFile(client, b"y".as_ptr(), 1, &mut n, 0) as u32, 1)?;
        c.eq(WriteFile(client, b"z".as_ptr(), 1, &mut n, 0) as u32, 1)?;
        WaitForThreadpoolIoCallbacks(io, 0);
        c.eq(seen.count.load(Ordering::SeqCst), 2)?;
        c.eq(seen.result.load(Ordering::SeqCst), 0)?;
        // Cancelled by the wait: no callback.
        seen.count.store(0, Ordering::SeqCst);
        StartThreadpoolIo(io);
        WaitForThreadpoolIoCallbacks(io, 1);
        c.eq(seen.count.load(Ordering::SeqCst), 0)?;
        // A read that completes at once still runs the callback.
        StartThreadpoolIo(io);
        c.eq(WriteFile(client, b"w".as_ptr(), 1, &mut n, 0) as u32, 1)?;
        c.eq(
            ReadFile(server, a.as_mut_ptr(), 1, core::ptr::null_mut(), (&raw mut ov) as usize)
                as u32,
            1,
        )?;
        WaitForThreadpoolIoCallbacks(io, 0);
        c.eq(seen.count.load(Ordering::SeqCst), 1)?;
        c.ok(seen.overlapped.load(Ordering::SeqCst) == (&raw const ov) as usize, 0)?;
        c.eq(seen.bytes.load(Ordering::SeqCst) as u32, 1)?;
        // CancelThreadpoolIo: no operation after all.
        seen.count.store(0, Ordering::SeqCst);
        StartThreadpoolIo(io);
        CancelThreadpoolIo(io);
        WaitForThreadpoolIoCallbacks(io, 0);
        c.eq(seen.count.load(Ordering::SeqCst), 0)?;
        // CancelIo: ERROR_OPERATION_ABORTED, no bytes.
        StartThreadpoolIo(io);
        c.fails(
            ReadFile(server, a.as_mut_ptr(), 1, core::ptr::null_mut(), (&raw mut ov) as usize)
                as usize,
            ERROR_IO_PENDING,
        )?;
        c.eq(CancelIo(server) as u32, 1)?;
        WaitForThreadpoolIoCallbacks(io, 0);
        c.eq(seen.count.load(Ordering::SeqCst), 1)?;
        c.ok(seen.overlapped.load(Ordering::SeqCst) == (&raw const ov) as usize, 0)?;
        c.eq(seen.result.load(Ordering::SeqCst), ERROR_OPERATION_ABORTED)?;
        c.eq(seen.bytes.load(Ordering::SeqCst) as u32, 0)?;
        CloseHandle(event);
        CloseHandle(client);
        CloseHandle(server);
        CloseThreadpoolIo(io);
        CloseThreadpool(pool);
    }
    Ok(())
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    // SAFETY: plain call.
    MAIN_TID.store(unsafe { GetCurrentThreadId() }, Ordering::SeqCst);
    pools(&mut c)?;
    environments(&mut c)?;
    one_thread(&mut c)?;
    groups(&mut c)?;
    instances(&mut c)?;
    timers(&mut c)?;
    waits(&mut c)?;
    io(&mut c)?;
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
