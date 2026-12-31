//! The part of the Universal C Runtime (api-ms-win-crt-*) that a program's
//! start calls when the compiler's own start-up code is linked into it and
//! the UCRT is not ("hybrid CRT"), as in Microsoft Edit: Microsoft Learn,
//! "Internal CRT global state functions and variables", and each
//! function's own page.
//!
//! Narrow text is UTF-8 here, not a code page.

use crate::heap::{GetProcessHeap, HeapAlloc, HeapFree, HeapReAlloc, HeapSize};
use crate::misc::{ExitProcess, GetCommandLineW, environment};
use crate::nt::wide;
use crate::state;
use core::ptr::{null_mut, write_bytes};

type Function = Option<extern "C" fn()>;
type Checked = Option<extern "C" fn() -> i32>;
type ThreadExit = Option<extern "system" fn(*const u8, u32, *const u8)>;

const ENOMEM: i32 = 12;
const EINVAL: i32 = 22;

pub struct Crt {
    argc: i32,
    argv: *mut *mut u8,
    environment: *mut *mut u8,
    errno: i32,
    commode: i32,
    file_mode: i32,
    new_mode: i32,
    at_exit: OnExit,
    thread_exit: ThreadExit,
}

impl Crt {
    pub const fn new() -> Self {
        Crt {
            argc: 0,
            argv: null_mut(),
            environment: null_mut(),
            errno: 0,
            commode: 0,
            file_mode: 0x4000, // _O_TEXT
            new_mode: 0,
            at_exit: OnExit { first: null_mut(), last: null_mut(), end: null_mut() },
            thread_exit: None,
        }
    }
}

fn crt() -> *mut Crt {
    // SAFETY: an address within the state.
    unsafe { &raw mut (*state()).crt }
}

// --- Memory ----------------------------------------------------------------

fn or_errno(p: *mut u8) -> *mut u8 {
    if p.is_null() {
        // SAFETY: a plain word.
        unsafe { (*crt()).errno = ENOMEM };
    }
    p
}

#[unsafe(no_mangle)]
pub extern "C" fn malloc(size: usize) -> *mut u8 {
    or_errno(HeapAlloc(GetProcessHeap(), 0, size))
}

#[unsafe(no_mangle)]
pub extern "C" fn calloc(count: usize, size: usize) -> *mut u8 {
    or_errno(match count.checked_mul(size) {
        Some(size) => HeapAlloc(GetProcessHeap(), 8, size), // HEAP_ZERO_MEMORY
        None => null_mut(),
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn free(p: *mut u8) {
    // SAFETY: the caller's block, or null.
    unsafe { HeapFree(GetProcessHeap(), 0, p) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn realloc(p: *mut u8, size: usize) -> *mut u8 {
    // SAFETY: the caller's block, or null.
    unsafe {
        if p.is_null() {
            return malloc(size);
        }
        if size == 0 {
            free(p);
            return null_mut();
        }
        or_errno(HeapReAlloc(GetProcessHeap(), 0, p, size))
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn _msize(p: *const u8) -> usize {
    // SAFETY: the caller's block.
    unsafe { HeapSize(GetProcessHeap(), 0, p) }
}

/// No new-handler was set: there is nothing it could free.
#[unsafe(no_mangle)]
pub extern "C" fn _callnewh(_: usize) -> i32 {
    0
}

// --- Strings ----------------------------------------------------------------

/// What does not fit is not copied: an empty string and ERANGE. (The UCRT
/// would call the invalid parameter handler, which ends the process unless
/// the program set one: said, as nothing here has one.)
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strcpy_s(to: *mut u8, size: usize, from: *const u8) -> i32 {
    // SAFETY: the caller's buffer of `size` bytes and its string.
    unsafe {
        if to.is_null() || size == 0 {
            return EINVAL;
        }
        if !from.is_null() {
            for n in 0..size {
                let b = from.add(n).read();
                to.add(n).write(b);
                if b == 0 {
                    return 0;
                }
            }
        }
        to.write(0);
        crate::missing("ucrt!strcpy_s: the invalid parameter handler");
        if from.is_null() { EINVAL } else { 34 } // ERANGE
    }
}

/// (In assembly: the compiler would make a loop into a call of itself.)
///
/// # Safety
/// `text` ends with a zero.
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub unsafe extern "C" fn strlen(text: *const u8) -> usize {
    core::arch::naked_asm!(
        "mov rax, rcx",
        "2:",
        "cmp byte ptr [rax], 0",
        "je 3f",
        "inc rax",
        "jmp 2b",
        "3:",
        "sub rax, rcx",
        "ret",
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wcsncmp(a: *const u16, b: *const u16, count: usize) -> i32 {
    for n in 0..count {
        // SAFETY: the caller's strings, up to their zeros.
        let (x, y) = unsafe { (a.add(n).read(), b.add(n).read()) };
        if x != y || x == 0 {
            return i32::from(x) - i32::from(y);
        }
    }
    0
}

// --- Words of state --------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "C" fn _errno() -> *mut i32 {
    // SAFETY: an address within the state. (One for all threads: a program
    // here has one.)
    unsafe { &raw mut (*crt()).errno }
}

#[unsafe(no_mangle)]
pub extern "C" fn __p__commode() -> *mut i32 {
    // SAFETY: an address within the state.
    unsafe { &raw mut (*crt()).commode }
}

#[unsafe(no_mangle)]
pub extern "C" fn _set_fmode(mode: i32) -> i32 {
    // _O_TEXT, _O_BINARY, _O_WTEXT
    if !matches!(mode, 0x4000 | 0x8000 | 0x1_0000) {
        // SAFETY: a plain word.
        unsafe { (*crt()).errno = EINVAL };
        return EINVAL;
    }
    // SAFETY: a plain word.
    unsafe { (*crt()).file_mode = mode };
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn _set_new_mode(mode: i32) -> i32 {
    if !matches!(mode, 0 | 1) {
        // SAFETY: a plain word.
        unsafe { (*crt()).errno = EINVAL };
        return -1;
    }
    // SAFETY: a plain word.
    unsafe { core::mem::replace(&mut (*crt()).new_mode, mode) }
}

/// There is one locale, C, for all threads.
#[unsafe(no_mangle)]
pub extern "C" fn _configthreadlocale(kind: i32) -> i32 {
    match kind {
        0 | 2 => 2, // _DISABLE_PER_THREAD_LOCALE: as it was
        1 => {
            crate::missing("ucrt!_configthreadlocale: a locale for each thread");
            2
        }
        _ => -1,
    }
}

/// Nothing here reports an error of mathematics to a handler.
#[unsafe(no_mangle)]
pub extern "C" fn __setusermatherr(_: *const u8) {}

/// A console program or not: it decides how the UCRT shows an error.
#[unsafe(no_mangle)]
pub extern "C" fn _set_app_type(_: i32) {}

// --- Arguments and environment ---------------------------------------------

/// Bytes appended to a block that has room for them.
struct Out(*mut u8);

impl Out {
    /// SAFETY: there is room for `c` (and all that was counted for it).
    unsafe fn push(&mut self, c: char) {
        let mut b = [0; 4];
        for &b in c.encode_utf8(&mut b).as_bytes() {
            unsafe {
                self.0.write(b);
                self.0 = self.0.add(1);
            }
        }
    }
}

fn chars(text: &[u16]) -> impl Iterator<Item = char> + '_ {
    char::decode_utf16(text.iter().copied()).map(|c| c.unwrap_or('\u{fffd}'))
}

/// A block for `strings` pointers, a null, and the text of `units` UTF-16
/// units (three bytes each at most) with its zeros.
fn table(strings: usize, units: usize) -> (*mut *mut u8, Out) {
    let table: *mut *mut u8 = malloc(8 * (strings + 1) + 3 * units + strings).cast();
    (table, Out(if table.is_null() { null_mut() } else { table.wrapping_add(strings + 1).cast() }))
}

/// "Parsing C command-line arguments": argv, on the heap.
#[unsafe(no_mangle)]
pub extern "C" fn _configure_narrow_argv(mode: i32) -> i32 {
    // SAFETY: the process's command line; the state; `table`'s block, which
    // has room for as many strings as units, and every unit at most once.
    unsafe {
        if mode == 0 || !(*crt()).argv.is_null() {
            return 0; // _crt_argv_no_arguments
        }
        let line = wide(GetCommandLineW());
        let (argv, mut out) = table(line.len() / 2 + 2, line.len());
        if argv.is_null() {
            return ENOMEM;
        }
        let mut c = chars(line).peekable();
        // The program's name: quotes group, a backslash is a backslash.
        let mut argc = 0;
        let mut quoted = false;
        argv.write(out.0);
        while let Some(x) = c.next_if(|&x| quoted || !matches!(x, ' ' | '\t')) {
            if x == '"' {
                quoted = !quoted;
            } else {
                out.push(x);
            }
        }
        out.push('\0');
        argc += 1;
        loop {
            while c.next_if(|x| matches!(x, ' ' | '\t')).is_some() {}
            if c.peek().is_none() {
                break;
            }
            argv.add(argc).write(out.0);
            argc += 1;
            quoted = false;
            while let Some(&x) = c.peek() {
                if !quoted && matches!(x, ' ' | '\t') {
                    break;
                }
                let mut slashes = 0;
                while c.next_if_eq(&'\\').is_some() {
                    slashes += 1;
                }
                let quote = c.next_if_eq(&'"').is_some();
                // Before a quote two of them mean one, and an odd one the
                // quote itself.
                (0..if quote { slashes / 2 } else { slashes }).for_each(|_| out.push('\\'));
                if quote && (slashes % 2 == 1 || quoted && c.next_if_eq(&'"').is_some()) {
                    out.push('"');
                } else if quote {
                    quoted = !quoted;
                } else if slashes == 0
                    && let Some(x) = c.next()
                {
                    out.push(x);
                }
            }
            out.push('\0');
        }
        argv.add(argc).write(null_mut());
        (*crt()).argc = argc as i32;
        (*crt()).argv = argv;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn __p___argc() -> *mut i32 {
    // SAFETY: an address within the state.
    unsafe { &raw mut (*crt()).argc }
}

#[unsafe(no_mangle)]
pub extern "C" fn __p___argv() -> *mut *mut *mut u8 {
    // SAFETY: an address within the state.
    unsafe { &raw mut (*crt()).argv }
}

#[unsafe(no_mangle)]
pub extern "C" fn _initialize_narrow_environment() -> i32 {
    // SAFETY: the state; `table`'s block, with room for what was counted.
    unsafe {
        if !(*crt()).environment.is_null() {
            return 0;
        }
        let (count, units) = environment().fold((0, 0), |(n, u), v| (n + 1, u + v.len()));
        let (list, mut out) = table(count, units);
        if list.is_null() {
            return -1;
        }
        let mut at = list;
        for variable in environment() {
            at.write(out.0);
            at = at.add(1);
            chars(variable).for_each(|c| out.push(c));
            out.push('\0');
        }
        at.write(null_mut());
        (*crt()).environment = list;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn _get_initial_narrow_environment() -> *mut *mut u8 {
    _initialize_narrow_environment();
    // SAFETY: a plain word.
    unsafe { (*crt()).environment }
}

// --- Start and end -----------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn _initterm(mut at: *const Function, end: *const Function) {
    // SAFETY: the caller's table.
    unsafe {
        while at < end {
            if let Some(f) = at.read() {
                f();
            }
            at = at.add(1);
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn _initterm_e(mut at: *const Checked, end: *const Checked) -> i32 {
    // SAFETY: the caller's table.
    unsafe {
        while at < end {
            if let Some(f) = at.read() {
                let result = f();
                if result != 0 {
                    return result;
                }
            }
            at = at.add(1);
        }
    }
    0
}

/// _onexit_table_t.
#[repr(C)]
pub struct OnExit {
    first: *mut Function,
    last: *mut Function,
    end: *mut Function,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn _initialize_onexit_table(table: *mut OnExit) -> i32 {
    if table.is_null() {
        return -1;
    }
    // SAFETY: the caller's table.
    unsafe {
        if (*table).first == (*table).end {
            write_bytes(table, 0, 1);
        }
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn _register_onexit_function(table: *mut OnExit, f: Function) -> i32 {
    if table.is_null() {
        return -1;
    }
    // SAFETY: the caller's table, whose block is of `realloc`'s.
    unsafe {
        let t = &mut *table;
        if t.last == t.end {
            let count = t.end.offset_from(t.first) as usize;
            let more = if count == 0 { 8 } else { 2 * count };
            let first: *mut Function = realloc(t.first.cast(), 8 * more).cast();
            if first.is_null() {
                return -1;
            }
            *t = OnExit { first, last: first.add(count), end: first.add(more) };
        }
        t.last.write(f);
        t.last = t.last.add(1);
    }
    0
}

/// The last registered runs first; one that registers another sees it run
/// next.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _execute_onexit_table(table: *mut OnExit) -> i32 {
    if table.is_null() {
        return -1;
    }
    // SAFETY: the caller's table.
    unsafe {
        while (*table).last > (*table).first {
            (*table).last = (*table).last.sub(1);
            if let Some(f) = (*table).last.read() {
                f();
            }
        }
        free((*table).first.cast());
        write_bytes(table, 0, 1);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn _crt_atexit(f: Function) -> i32 {
    // SAFETY: the state's table.
    unsafe { _register_onexit_function(&raw mut (*crt()).at_exit, f) }
}

#[unsafe(no_mangle)]
pub extern "C" fn _register_thread_local_exe_atexit_callback(f: ThreadExit) {
    // SAFETY: a plain word.
    unsafe { (*crt()).thread_exit = f };
}

/// `exit` without the end: the thread's own objects go first, then what
/// was registered.
#[unsafe(no_mangle)]
pub extern "C" fn _cexit() {
    // SAFETY: the state; the program's callback, once.
    unsafe {
        if let Some(f) = (*crt()).thread_exit.take() {
            f(core::ptr::null(), 0, core::ptr::null()); // DLL_PROCESS_DETACH
        }
        _execute_onexit_table(&raw mut (*crt()).at_exit);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _c_exit() {}

#[unsafe(no_mangle)]
pub extern "C" fn exit(status: i32) -> ! {
    _cexit();
    ExitProcess(status as u32)
}

#[unsafe(no_mangle)]
pub extern "C" fn _exit(status: i32) -> ! {
    ExitProcess(status as u32)
}

/// `__fastfail(FAST_FAIL_FATAL_APP_EXIT)`: the process ends at once.
#[unsafe(no_mangle)]
pub extern "C" fn abort() -> ! {
    // SAFETY: int 0x29 does not come back.
    unsafe { core::arch::asm!("int 0x29", in("ecx") 7, options(noreturn, nostack)) }
}

#[unsafe(no_mangle)]
pub extern "C" fn terminate() -> ! {
    abort()
}

#[unsafe(no_mangle)]
pub extern "C" fn _invalid_parameter_noinfo_noreturn() -> ! {
    // SAFETY: as above; FAST_FAIL_INVALID_ARG.
    unsafe { core::arch::asm!("int 0x29", in("ecx") 5, options(noreturn, nostack)) }
}

/// The filter around `main`: no signal has a handler here, so that the
/// search goes on (EXCEPTION_CONTINUE_SEARCH).
#[unsafe(no_mangle)]
pub extern "C" fn _seh_filter_exe(_: u32, _: *const u8) -> i32 {
    0
}
