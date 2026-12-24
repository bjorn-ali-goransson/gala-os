//! What gala's 32-bit DLLs read at x86 offsets and in x86 argument
//! slots, where the x64 layout differs, with the results Windows' WOW64
//! gives (each documented):
//!
//! - kernel32's SleepConditionVariableCS releases and retakes the
//!   critical section as it was held: RTL_CRITICAL_SECTION (winnt.h) is
//!   24 bytes on x86, RecursionCount at offset 8 (on x64 at 12, where x86
//!   has OwningThread). A timed-out wait returns FALSE with ERROR_TIMEOUT
//!   and the section is held once, as before; a waiter woken by another
//!   thread holds it once (RecursionCount 1), the other thread could enter
//!   it while the waiter slept, and after the waiter leaves it the section
//!   is free (TryEnterCriticalSection succeeds).
//! - user32's wvsprintfW reads a `va_list` of 4-byte slots, an `I64`
//!   argument taking two: `%s: %d %s`, `%I64d|%d`, `%Id %Iu` (pointer-sized,
//!   signed). wsprintfW (variadic, cdecl) takes `%I64d` as 8 bytes and `%Id`
//!   as a signed 32-bit value.
//! - msvcrt's __dllonexit grows a DLL's own exit table by one 4-byte entry
//!   per registration: three registrations leave three entries and return
//!   each function.
//!
//! Prints `wow64_layout_test: ok` and exits with 0, or prints
//! `wow64_layout_test: check N got X (line L)` and exits with N.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, Ordering};

type Handle = usize;
type Bool = i32;

#[link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, overlapped: usize) -> i32;
    fn GetLastError() -> u32;
    fn SetLastError(e: u32);
    fn CreateThread(
        security: usize,
        stack: usize,
        start: extern "system" fn(usize) -> u32,
        param: usize,
        flags: u32,
        id: *mut u32,
    ) -> Handle;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn CloseHandle(h: Handle) -> i32;
    fn Sleep(ms: u32);
    fn ExitProcess(code: u32) -> !;
    fn LoadLibraryA(name: *const u8) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> usize;
    fn InitializeCriticalSection(cs: *mut CriticalSection);
    fn EnterCriticalSection(cs: *mut CriticalSection);
    fn TryEnterCriticalSection(cs: *mut CriticalSection) -> Bool;
    fn LeaveCriticalSection(cs: *mut CriticalSection);
    fn InitializeConditionVariable(cv: *mut usize);
    fn SleepConditionVariableCS(cv: *mut usize, cs: *mut CriticalSection, ms: u32) -> Bool;
    fn WakeConditionVariable(cv: *mut usize);
}

// The memory routines the compiler calls: ntrt's x86 runtime.
use ntrt as _;

const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const ERROR_TIMEOUT: u32 = 1460;
const WAIT_OBJECT_0: u32 = 0;
/// How long a thread is given to finish before the check fails (a
/// give-up, not a timing check: a broken section hangs it).
const GIVE_UP_MS: u32 = 60_000;

/// RTL_CRITICAL_SECTION as winnt.h lays it out for x86.
#[repr(C)]
struct CriticalSection {
    debug_info: usize,
    lock_count: i32,
    recursion_count: i32,
    owning_thread: usize,
    lock_semaphore: usize,
    spin_count: usize,
}

const _: () = assert!(size_of::<CriticalSection>() == 24);

struct Shared<T>(core::cell::UnsafeCell<T>);

// SAFETY: the test's own synchronization (the section under test and
// atomics) orders every access.
unsafe impl<T> Sync for Shared<T> {}

impl<T> Shared<T> {
    fn get(&self) -> *mut T {
        self.0.get()
    }
}

static CS: Shared<CriticalSection> = Shared(core::cell::UnsafeCell::new(CriticalSection {
    debug_info: 0,
    lock_count: 0,
    recursion_count: 0,
    owning_thread: 0,
    lock_semaphore: 0,
    spin_count: 0,
}));
static CV: Shared<usize> = Shared(core::cell::UnsafeCell::new(0));
/// 1 once the waiter holds the section, 2 once the main thread lets it go
/// on.
static STAGE: AtomicU32 = AtomicU32::new(0);
/// The waiter's RecursionCount after its wait returned.
static WAITER_DEPTH: AtomicU32 = AtomicU32::new(u32::MAX);

fn print(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid arguments.
    unsafe {
        WriteFile(
            GetStdHandle(STD_OUTPUT_HANDLE),
            text.as_ptr(),
            text.len() as u32,
            &mut written,
            0,
        )
    };
}

/// Appends `v` in decimal to `out` at `*n`.
fn put_dec(out: &mut [u8], n: &mut usize, v: u32) {
    let mut digits = [0u8; 10];
    let mut d = 0;
    let mut v = v;
    loop {
        digits[d] = b'0' + (v % 10) as u8;
        d += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while d > 0 {
        d -= 1;
        out[*n] = digits[d];
        *n += 1;
    }
}

fn put(out: &mut [u8], n: &mut usize, s: &[u8]) {
    out[*n..*n + s.len()].copy_from_slice(s);
    *n += s.len();
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn eq(&mut self, got: u32, want: u32) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    /// A failure names its check, what was got and the source line, in
    /// one write.
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u32) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        let mut line = [0u8; 96];
        let mut n = 0;
        put(&mut line, &mut n, b"wow64_layout_test: check ");
        put_dec(&mut line, &mut n, self.0);
        put(&mut line, &mut n, b" got ");
        put_dec(&mut line, &mut n, got);
        put(&mut line, &mut n, b" (line ");
        put_dec(&mut line, &mut n, core::panic::Location::caller().line());
        put(&mut line, &mut n, b")\r\n");
        print(&line[..n]);
        Err(self.0)
    }

    /// The NUL-terminated UTF-16 text at `buf` is `want` (ASCII) and
    /// `len` its length.
    #[track_caller]
    fn text(&mut self, buf: &[u16], len: i32, want: &str) -> Result<(), u32> {
        let same = buf.iter().take_while(|&&u| u != 0).copied().eq(want.bytes().map(u16::from));
        self.ok(same, len as u32)?;
        self.eq(len as u32, want.len() as u32)
    }
}

/// A NUL-terminated UTF-16 copy of ASCII `s`.
fn wide(s: &str) -> [u16; 64] {
    let mut out = [0u16; 64];
    for (d, b) in out.iter_mut().zip(s.bytes()) {
        *d = u16::from(b);
    }
    out
}

/// The section's RecursionCount, read at its x86 offset.
fn depth() -> u32 {
    // SAFETY: the static section; the field is read while this thread
    // holds it, or after the threads that changed it were joined.
    unsafe { core::ptr::addr_of!((*CS.get()).recursion_count).read_volatile() as u32 }
}

/// The waiter: holds the section, sleeps on the condition variable until
/// the main thread says go, and records how it holds the section then.
extern "system" fn waiter(_: usize) -> u32 {
    // SAFETY: the static section and condition variable, initialized
    // before this thread starts.
    unsafe {
        EnterCriticalSection(CS.get());
        STAGE.store(1, Ordering::SeqCst);
        let mut woken = 1;
        while STAGE.load(Ordering::SeqCst) != 2 && woken != 0 {
            woken = SleepConditionVariableCS(CV.get(), CS.get(), u32::MAX);
        }
        WAITER_DEPTH.store(depth(), Ordering::SeqCst);
        LeaveCriticalSection(CS.get());
    }
    0
}

fn critical_section(c: &mut Checks) -> Result<(), u32> {
    print(b"wow64_layout_test: SleepConditionVariableCS\r\n");
    // SAFETY: the static section and condition variable; the waiter
    // thread is joined before they are looked at again.
    unsafe {
        InitializeCriticalSection(CS.get());
        InitializeConditionVariable(CV.get());
        // A timed-out wait: FALSE, ERROR_TIMEOUT, the section held once.
        EnterCriticalSection(CS.get());
        c.eq(depth(), 1)?;
        SetLastError(0);
        c.eq(SleepConditionVariableCS(CV.get(), CS.get(), 10) as u32, 0)?;
        c.eq(GetLastError(), ERROR_TIMEOUT)?;
        c.eq(depth(), 1)?;
        LeaveCriticalSection(CS.get());
        c.eq(depth(), 0)?;
        // A waiter woken by this thread.
        let thread = CreateThread(0, 0, waiter, 0, 0, core::ptr::null_mut());
        c.ok(thread != 0, GetLastError())?;
        let mut waited = 0;
        while STAGE.load(Ordering::SeqCst) != 1 && waited < GIVE_UP_MS {
            Sleep(1);
            waited += 1;
        }
        c.eq(STAGE.load(Ordering::SeqCst), 1)?;
        // The waiter sleeps with the section released: this thread gets it
        // (held once).
        EnterCriticalSection(CS.get());
        c.eq(depth(), 1)?;
        STAGE.store(2, Ordering::SeqCst);
        WakeConditionVariable(CV.get());
        LeaveCriticalSection(CS.get());
        c.eq(WaitForSingleObject(thread, GIVE_UP_MS), WAIT_OBJECT_0)?;
        CloseHandle(thread);
        c.eq(WAITER_DEPTH.load(Ordering::SeqCst), 1)?;
        // The waiter's one Leave freed it.
        c.eq(depth(), 0)?;
        c.eq(TryEnterCriticalSection(CS.get()) as u32, 1)?;
        c.eq(depth(), 1)?;
        LeaveCriticalSection(CS.get());
    }
    Ok(())
}

type Wvsprintf = unsafe extern "system" fn(*mut u16, *const u16, *const usize) -> i32;
type Wsprintf = unsafe extern "C" fn(*mut u16, *const u16, ...) -> i32;

fn wsprintf(c: &mut Checks) -> Result<(), u32> {
    print(b"wow64_layout_test: wvsprintfW\r\n");
    // SAFETY: user32's exports, by their documented signatures; the
    // buffers hold the 1024 characters wsprintf may write.
    unsafe {
        let user32 = LoadLibraryA(c"user32.dll".as_ptr().cast());
        c.ok(user32 != 0, GetLastError())?;
        let v = GetProcAddress(user32, c"wvsprintfW".as_ptr().cast());
        let s = GetProcAddress(user32, c"wsprintfW".as_ptr().cast());
        c.ok(v != 0 && s != 0, GetLastError())?;
        let wvsprintf: Wvsprintf = core::mem::transmute(v);
        let wsprintf: Wsprintf = core::mem::transmute(s);
        let mut buf = [0u16; 1024];
        let (a, b) = (wide("a"), wide("b"));
        // One 4-byte slot per argument.
        let args = [a.as_ptr() as usize, 42, b.as_ptr() as usize];
        let n = wvsprintf(buf.as_mut_ptr(), wide("%s: %d %s").as_ptr(), args.as_ptr());
        c.text(&buf, n, "a: 42 b")?;
        // I64: two slots, low half first.
        let big = -5_000_000_000i64 as u64;
        let args = [big as u32 as usize, (big >> 32) as u32 as usize, 7];
        let n = wvsprintf(buf.as_mut_ptr(), wide("%I64d|%d").as_ptr(), args.as_ptr());
        c.text(&buf, n, "-5000000000|7")?;
        // I: pointer-sized, here 4 bytes.
        let args = [-3isize as usize, 5];
        let n = wvsprintf(buf.as_mut_ptr(), wide("%Id %Iu").as_ptr(), args.as_ptr());
        c.text(&buf, n, "-3 5")?;
        // The variadic form: the same slots on the caller's stack.
        let n = wsprintf(buf.as_mut_ptr(), wide("%I64d %d").as_ptr(), -5_000_000_000i64, 7i32);
        c.text(&buf, n, "-5000000000 7")?;
        let n = wsprintf(buf.as_mut_ptr(), wide("%Id|%s").as_ptr(), -3isize, b.as_ptr());
        c.text(&buf, n, "-3|b")?;
    }
    Ok(())
}

type Malloc = unsafe extern "C" fn(usize) -> *mut usize;
type Free = unsafe extern "C" fn(*mut usize);
type DllOnExit = unsafe extern "C" fn(usize, *mut *mut usize, *mut *mut usize) -> usize;

extern "C" fn exit_a() {}
extern "C" fn exit_b() {}
extern "C" fn exit_c() {}

fn dllonexit(c: &mut Checks) -> Result<(), u32> {
    print(b"wow64_layout_test: __dllonexit\r\n");
    // SAFETY: msvcrt's exports, by their documented signatures; the table
    // is a malloc block of msvcrt's, as a DLL's startup code makes it.
    unsafe {
        let msvcrt = LoadLibraryA(c"msvcrt.dll".as_ptr().cast());
        c.ok(msvcrt != 0, GetLastError())?;
        let m = GetProcAddress(msvcrt, c"malloc".as_ptr().cast());
        let f = GetProcAddress(msvcrt, c"free".as_ptr().cast());
        let d = GetProcAddress(msvcrt, c"__dllonexit".as_ptr().cast());
        c.ok(m != 0 && f != 0 && d != 0, GetLastError())?;
        let malloc: Malloc = core::mem::transmute(m);
        let free: Free = core::mem::transmute(f);
        let dllonexit: DllOnExit = core::mem::transmute(d);
        let mut begin = malloc(32 * size_of::<usize>());
        c.ok(!begin.is_null(), 0)?;
        let mut end = begin;
        for func in [exit_a as extern "C" fn(), exit_b, exit_c].map(|f| f as usize) {
            c.eq(dllonexit(func, &mut begin, &mut end) as u32, func as u32)?;
        }
        c.eq((end as usize - begin as usize) as u32, 3 * size_of::<usize>() as u32)?;
        free(begin);
    }
    Ok(())
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    critical_section(&mut c)?;
    wsprintf(&mut c)?;
    dllonexit(&mut c)?;
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            print(b"wow64_layout_test: ok\r\n");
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
