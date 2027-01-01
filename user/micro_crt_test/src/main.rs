//! The start and the end of a program whose compiler's start-up code is
//! linked into it while the Universal C Runtime is not: every function
//! such a program calls of kernel32 and the UCRT, by Microsoft's
//! documentation. Run it as `micro_crt_test.exe "a b" c\"d "" e\\ "f""g"`.
//! Prints `micro_crt_test: ok`, or the first line that failed and exits
//! with its number.

#![no_std]
#![no_main]

#[path = "../../micro_kernel32/src/compiler.rs"]
mod compiler;

use core::hint::black_box;
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

type Function = Option<extern "C" fn()>;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> usize;
    fn WriteFile(h: usize, text: *const u8, len: u32, done: *mut u32, ov: usize) -> i32;
    fn GetCurrentProcessId() -> u32;
    fn GetCurrentThreadId() -> u32;
    fn GetSystemTimeAsFileTime(out: *mut u64);
    fn IsProcessorFeaturePresent(n: u32) -> i32;
    fn IsDebuggerPresent() -> i32;
    fn GetStartupInfoW(out: *mut [u32; 26]);
    fn InitializeSListHead(head: *mut Aligned);
    fn InterlockedFlushSList(head: *mut Aligned) -> usize;
    fn EncodePointer(p: usize) -> usize;
    fn DecodePointer(p: usize) -> usize;
    fn TlsAlloc() -> u32;
    fn TlsGetValue(n: u32) -> usize;
    fn TlsSetValue(n: u32, value: usize) -> i32;
    fn TlsFree(n: u32) -> i32;
    fn FlsAlloc(callback: Option<extern "system" fn(usize)>) -> u32;
    fn FlsGetValue(n: u32) -> usize;
    fn FlsSetValue(n: u32, value: usize) -> i32;
    fn FlsFree(n: u32) -> i32;
    fn GetLastError() -> u32;
    fn SetLastError(code: u32);
    fn InitializeCriticalSectionAndSpinCount(s: *mut [usize; 5], spins: u32) -> i32;
    fn InitializeCriticalSectionEx(s: *mut [usize; 5], spins: u32, flags: u32) -> i32;
    fn EnterCriticalSection(s: *mut [usize; 5]);
    fn TryEnterCriticalSection(s: *mut [usize; 5]) -> i32;
    fn LeaveCriticalSection(s: *mut [usize; 5]);
    fn DeleteCriticalSection(s: *mut [usize; 5]);
    fn SetUnhandledExceptionFilter(filter: usize) -> usize;
    fn RtlPcToFileHeader(pc: usize, base: *mut usize) -> usize;
    fn RtlCaptureContext(context: *mut Context);
    fn GetModuleHandleW(name: *const u16) -> usize;
    fn GetModuleHandleExW(flags: u32, name: *const u16, module: *mut usize) -> i32;
    fn IsThreadAFiber() -> i32;
    fn GetProcessHeap() -> usize;
    fn HeapSize(heap: usize, flags: u32, p: *const u8) -> usize;
    fn FreeLibrary(module: usize) -> i32;
}

#[link(name = "api-ms-win-crt-runtime-l1-1-0", kind = "raw-dylib")]
unsafe extern "C" {
    fn _initterm(first: *const Function, end: *const Function);
    fn _initterm_e(first: *const Check, end: *const Check) -> i32;
    fn _configure_narrow_argv(mode: i32) -> i32;
    fn _initialize_narrow_environment() -> i32;
    fn _get_initial_narrow_environment() -> *mut *mut u8;
    fn __p___argc() -> *mut i32;
    fn __p___argv() -> *mut *mut *mut u8;
    fn _set_app_type(kind: i32);
    fn _errno() -> *mut i32;
    fn _initialize_onexit_table(table: *mut [usize; 3]) -> i32;
    fn _register_onexit_function(table: *mut [usize; 3], f: Function) -> i32;
    fn _execute_onexit_table(table: *mut [usize; 3]) -> i32;
    fn _crt_atexit(f: Function) -> i32;
    fn _register_thread_local_exe_atexit_callback(
        f: Option<extern "system" fn(*const u8, u32, *const u8)>,
    );
    fn exit(status: i32) -> !;
}

#[link(name = "api-ms-win-crt-heap-l1-1-0", kind = "raw-dylib")]
unsafe extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn calloc(count: usize, size: usize) -> *mut u8;
    fn realloc(p: *mut u8, size: usize) -> *mut u8;
    fn free(p: *mut u8);
    fn _set_new_mode(mode: i32) -> i32;
}

#[link(name = "api-ms-win-crt-string-l1-1-0", kind = "raw-dylib")]
unsafe extern "C" {
    fn strcpy_s(to: *mut u8, size: usize, from: *const u8) -> i32;
    fn strlen(text: *const u8) -> usize;
    fn wcsncmp(a: *const u16, b: *const u16, count: usize) -> i32;
}

#[link(name = "api-ms-win-crt-stdio-l1-1-0", kind = "raw-dylib")]
unsafe extern "C" {
    fn _set_fmode(mode: i32) -> i32;
    fn __p__commode() -> *mut i32;
}

#[link(name = "api-ms-win-crt-locale-l1-1-0", kind = "raw-dylib")]
unsafe extern "C" {
    fn _configthreadlocale(kind: i32) -> i32;
}

#[link(name = "api-ms-win-crt-math-l1-1-0", kind = "raw-dylib")]
unsafe extern "C" {
    fn __setusermatherr(f: *const u8);
    fn pow(x: f64, y: f64) -> f64;
}

type Check = Option<extern "C" fn() -> i32>;

#[repr(C, align(16))]
struct Aligned([u64; 2]);
#[repr(C, align(16))]
struct Context([u64; 154]);

fn say(text: &[u8]) {
    let mut done = 0;
    // SAFETY: a valid buffer and its length.
    unsafe {
        WriteFile(GetStdHandle(-11i32 as u32), text.as_ptr(), text.len() as u32, &mut done, 0)
    };
}

/// The program ends at the first thing that is not so: its line.
#[track_caller]
fn expect(ok: bool) {
    if !ok {
        let line = core::panic::Location::caller().line();
        let digits = [100, 10, 1].map(|n| b'0' + (line / n % 10) as u8);
        say(b"micro_crt_test: FAILED, line ");
        say(&digits);
        say(b"\r\n");
        // SAFETY: ends the process.
        unsafe { exit(line as i32) }
    }
}

/// The heap under many small blocks, and at the end of the RAM.
fn heap() {
    /// A block's first word is the one before it, the rest its size's.
    unsafe fn fill(p: *mut u8, before: *mut u8, size: usize) -> *mut u8 {
        unsafe {
            p.cast::<*mut u8>().write(before);
            p.add(8).write_bytes(size as u8, size - 8);
        }
        p
    }
    /// The block before it, once it is what `fill` made it and is freed.
    unsafe fn empty(p: *mut u8, size: usize) -> *mut u8 {
        unsafe {
            expect((8..size).all(|n| *p.add(n) == size as u8));
            expect(HeapSize(GetProcessHeap(), 0, p) == size);
            let before = p.cast::<*mut u8>().read();
            free(p);
            before
        }
    }
    // SAFETY: the heap's own blocks, within their sizes.
    unsafe {
        // Hundreds of a size, some freed and used again for others.
        let mut last = [null_mut(); 4];
        const SIZES: [usize; 4] = [24, 32, 40, 100];
        for round in 0..3 {
            for (last, size) in last.iter_mut().zip(SIZES) {
                for _ in 0..200 {
                    let p = calloc(1, size);
                    expect(!p.is_null() && p.addr().is_multiple_of(16));
                    expect((0..size).all(|n| *p.add(n) == 0));
                    *last = fill(p, *last, size);
                }
                for _ in 0..200 * (round % 2) + 100 {
                    *last = empty(*last, size);
                }
            }
        }
        // One of them grows, and what was in it goes along.
        let p = realloc(last[1], 48);
        expect(!p.is_null() && *p.add(31) == 32);
        last[1] = p.cast::<*mut u8>().read();
        free(p);
        for (mut last, size) in last.into_iter().zip(SIZES) {
            while !last.is_null() {
                last = empty(last, size);
            }
        }
        // What was freed is there for blocks of any size.
        for size in [40_000, 1000, 60_000, 32] {
            let mut last = null_mut();
            for _ in 0..60_000 / size {
                let p = malloc(size);
                expect(!p.is_null());
                last = fill(p, last, size);
            }
            while !last.is_null() {
                last = empty(last, size);
            }
        }
        // As much as there is, or a lot: every block is one that can be
        // used, and the program is told when there is none.
        for size in [1000, 32, 30_000] {
            let mut last = null_mut();
            for _ in 0..2_000_000 / size {
                *_errno() = 0;
                let p = malloc(size);
                if p.is_null() {
                    expect(*_errno() == 12);
                    break;
                }
                last = fill(p, last, size);
            }
            expect(!last.is_null());
            while !last.is_null() {
                last = empty(last, size);
            }
        }
    }
}

/// What ran, a digit for each.
static RAN: AtomicU32 = AtomicU32::new(0);

fn ran(n: u32) {
    RAN.store(RAN.load(Relaxed) * 10 + n, Relaxed);
}
extern "C" fn one() {
    ran(1);
}
extern "C" fn two() {
    ran(2);
}
extern "C" fn three() {
    ran(3);
}
extern "C" fn fine() -> i32 {
    ran(4);
    0
}
extern "C" fn fails() -> i32 {
    ran(5);
    77
}
extern "system" fn fiber(value: usize) {
    ran(value as u32);
}
extern "system" fn thread_ends(_: *const u8, reason: u32, _: *const u8) {
    expect(reason == 0 && RAN.load(Relaxed) == 0);
    ran(6);
}
extern "C" fn last() {
    expect(RAN.swap(0, Relaxed) == 67);
    say(b"micro_crt_test: ok\r\n");
}
extern "C" fn before_last() {
    ran(7);
}

unsafe fn is(p: *const u8, text: &[u8]) -> bool {
    // SAFETY: a string that ends with a zero, as `text` does.
    (0..text.len()).all(|n| unsafe { *p.add(n) } == text[n])
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    // SAFETY: each call as documented, on memory of this program's.
    unsafe {
        // Identity and time.
        expect(GetCurrentProcessId() != 0 && GetCurrentThreadId() != 0);
        let (mut a, mut b) = (0, 0);
        GetSystemTimeAsFileTime(&mut a);
        GetSystemTimeAsFileTime(&mut b);
        expect(a > 0x01d0_0000_0000_0000 && b >= a);
        // SSE2 and fast fail: every x64 processor and Windows since 8.
        expect(IsProcessorFeaturePresent(10) != 0 && IsProcessorFeaturePresent(23) != 0);
        expect(IsProcessorFeaturePresent(1000) == 0 && IsDebuggerPresent() == 0);
        let mut info = [0xffff_ffff; 26];
        GetStartupInfoW(&mut info);
        expect(info[0] == 104 && info[1..4] == [0; 3]);
        let mut head = Aligned([1, 2]);
        InitializeSListHead(&mut head);
        expect(head.0 == [0, 0] && InterlockedFlushSList(&mut head) == 0);
        let p = &raw const info as usize;
        expect(EncodePointer(p) != p && DecodePointer(EncodePointer(p)) == p);

        // The C runtime's settings.
        _set_app_type(1);
        expect(_set_fmode(0x4000) == 0 && _set_fmode(3) == 22);
        *__p__commode() = 0;
        expect(_configthreadlocale(0) == 2);
        expect(_set_new_mode(0) == 0);
        __setusermatherr(null());
        expect(pow(2.0, 10.0) == 1024.0);
        *_errno() = 5;
        expect(*_errno() == 5);

        // argv, by "Parsing C command-line arguments".
        expect(_configure_narrow_argv(1) == 0);
        expect(*__p___argc() == 6);
        let argv = *__p___argv();
        expect(!is(*argv, b"\0") && (*argv.add(6)).is_null());
        for (n, text) in [&b"a b\0"[..], b"c\"d\0", b"\0", b"e\\\\\0", b"f\"g\0"].iter().enumerate()
        {
            expect(is(*argv.add(n + 1), text));
        }
        expect(_initialize_narrow_environment() == 0);
        let mut list = _get_initial_narrow_environment();
        let mut found = false;
        while !(*list).is_null() {
            found |= is(*list, b"SystemRoot=");
            list = list.add(1);
        }
        expect(found);

        // Tables of functions.
        let table = [None, Some(one as extern "C" fn()), None, Some(two)];
        let range = table.as_ptr_range();
        _initterm(range.start, range.end);
        expect(RAN.swap(0, Relaxed) == 12);
        let table = [None, Some(fine as extern "C" fn() -> i32), Some(fails), Some(fine)];
        let range = table.as_ptr_range();
        expect(_initterm_e(range.start, range.end) == 77 && RAN.swap(0, Relaxed) == 45);
        expect(_initterm_e(range.start, range.start.add(2)) == 0 && RAN.swap(0, Relaxed) == 4);
        let mut table = [0; 3];
        expect(_initialize_onexit_table(&mut table) == 0);
        for f in [one, two, three] {
            expect(_register_onexit_function(&mut table, Some(f)) == 0);
        }
        expect(_execute_onexit_table(&mut table) == 0 && RAN.swap(0, Relaxed) == 321);

        // Memory.
        heap();
        let p = calloc(10, 10);
        expect(!p.is_null() && (0..100).all(|n| *p.add(n) == 0));
        *p.add(99) = 9;
        let p = realloc(p, 5000);
        expect(!p.is_null() && *p.add(99) == 9);
        free(p);
        free(null_mut());
        // (The compiler knows these names, and drops a block nobody uses.)
        expect(black_box(calloc(usize::MAX, 2)).is_null() && *_errno() == 12);
        let p = black_box(malloc(0));
        expect(!p.is_null());
        free(p);

        // Strings.
        let mut copy = [1; 4];
        expect(strcpy_s(copy.as_mut_ptr(), 4, c"abc".as_ptr().cast()) == 0 && copy == *b"abc\0");
        expect(strlen(black_box(c"abc".as_ptr().cast())) == 3);
        expect(strlen(black_box(c"".as_ptr().cast())) == 0);
        let (x, y) = ([97, 98, 0], [97, 99, 0]);
        expect(wcsncmp(x.as_ptr(), y.as_ptr(), 1) == 0 && wcsncmp(x.as_ptr(), y.as_ptr(), 3) < 0);

        // Slots.
        let n = TlsAlloc();
        SetLastError(5);
        expect(n != u32::MAX && TlsGetValue(n) == 0 && GetLastError() == 0);
        let m = FlsAlloc(Some(fiber));
        expect(TlsSetValue(n, 11) != 0 && FlsSetValue(m, 8) != 0);
        expect(TlsGetValue(n) == 11 && FlsGetValue(m) == 8);
        expect(TlsFree(n) != 0 && FlsFree(m) != 0 && RAN.swap(0, Relaxed) == 8);

        // Critical sections.
        let mut s = [0; 5];
        expect(InitializeCriticalSectionAndSpinCount(&mut s, 4000) != 0);
        EnterCriticalSection(&mut s);
        expect(TryEnterCriticalSection(&mut s) != 0);
        LeaveCriticalSection(&mut s);
        LeaveCriticalSection(&mut s);
        EnterCriticalSection(&mut s);
        LeaveCriticalSection(&mut s);
        DeleteCriticalSection(&mut s);
        expect(InitializeCriticalSectionEx(&mut s, 0, 0) != 0);
        DeleteCriticalSection(&mut s);

        // For a process that fails.
        expect(SetUnhandledExceptionFilter(0) == 0);
        let me = GetModuleHandleW(null());
        let mut base = 0;
        expect(RtlPcToFileHeader(mainCRTStartup as *const () as usize, &mut base) == me);
        expect(base == me && RtlPcToFileHeader(0x10, &mut base) == 0 && base == 0);
        let mut context = Context([0; 154]);
        RtlCaptureContext(&mut context);
        let (rsp, rip) = (context.0[0x98 / 8] as usize, context.0[0xf8 / 8] as usize);
        let here = &raw const context as usize;
        expect(rsp <= here && here - rsp < 0x4000 && rip - me < 0x10000);
        let library = ['k', 'e', 'r', 'n', 'e', 'l', '3', '2', '\0'].map(|c| c as u16);
        let library = GetModuleHandleW(library.as_ptr());
        expect(library != 0 && FreeLibrary(library) != 0);

        // By name, by an address inside (4), and neither.
        let mut found = 1;
        expect(GetModuleHandleExW(0, null(), &mut found) != 0 && found == me);
        let inside = mainCRTStartup as *const () as *const u16;
        expect(GetModuleHandleExW(4 | 2, inside, &mut found) != 0 && found == me);
        expect(GetModuleHandleExW(4 | 2, library as *const u16, &mut found) != 0);
        expect(found == library);
        let nowhere = 0x10 as *const u16;
        expect(GetModuleHandleExW(4, nowhere, &mut found) == 0 && found == 0);
        expect(GetLastError() == 126);
        let none = ['n', 'o', '\0'].map(|c| c as u16);
        expect(GetModuleHandleExW(2, none.as_ptr(), &mut found) == 0 && found == 0);
        expect(GetLastError() == 126);
        expect(GetModuleHandleExW(0, null(), null_mut()) == 0 && GetLastError() == 87);
        expect(IsThreadAFiber() == 0);

        // The end: the thread's callback, then these, the last first.
        _register_thread_local_exe_atexit_callback(Some(thread_ends));
        expect(_crt_atexit(Some(last)) == 0 && _crt_atexit(Some(before_last)) == 0);
        exit(0)
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { exit(9) }
}
