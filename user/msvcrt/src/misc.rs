//! The rest of the C library OpenSSL needs: string copies and searches,
//! number parsing (strtol and friends), wide strings, the "C" locale
//! queries, strerror, raise, _time64 and the runtime's locks.

use crate::heap::malloc;
use core::ptr::null_mut;

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetSystemTimeAsFileTime(time: *mut u64);
}

/// The bytes of a NUL-terminated string.
///
/// # Safety
/// `s` is NUL-terminated.
unsafe fn bytes<'a>(s: *const u8) -> &'a [u8] {
    // SAFETY: forwarded.
    unsafe { crate::c_str(s) }
}

#[unsafe(no_mangle)]
pub extern "C" fn strcpy(dst: *mut u8, src: *const u8) -> *mut u8 {
    // SAFETY: the caller's string and a buffer that holds it.
    unsafe {
        let s = bytes(src);
        core::ptr::copy(s.as_ptr(), dst, s.len());
        *dst.add(s.len()) = 0;
    }
    dst
}

/// strncpy: at most `n` bytes, zero-padded, not terminated if `src` fills it.
#[unsafe(no_mangle)]
pub extern "C" fn strncpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    // SAFETY: the caller's string and `n`-byte buffer.
    unsafe {
        let mut i = 0;
        while i < n && *src.add(i) != 0 {
            *dst.add(i) = *src.add(i);
            i += 1;
        }
        while i < n {
            *dst.add(i) = 0;
            i += 1;
        }
    }
    dst
}

#[unsafe(no_mangle)]
pub extern "C" fn strcat(dst: *mut u8, src: *const u8) -> *mut u8 {
    // SAFETY: the caller's strings; `dst` has room for both.
    unsafe { strcpy(dst.add(crate::strlen(dst)), src) };
    dst
}

#[unsafe(no_mangle)]
pub extern "C" fn strrchr(s: *const u8, c: i32) -> *mut u8 {
    let c = c as u8;
    // SAFETY: the caller's NUL-terminated string (its terminator matches 0).
    unsafe {
        let b = bytes(s);
        if c == 0 {
            return s.add(b.len()).cast_mut();
        }
        b.iter().rposition(|&x| x == c).map_or(null_mut(), |i| s.add(i).cast_mut())
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn strspn(s: *const u8, accept: *const u8) -> usize {
    // SAFETY: the caller's NUL-terminated strings.
    unsafe {
        let a = bytes(accept);
        bytes(s).iter().take_while(|c| a.contains(c)).count()
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn strcspn(s: *const u8, reject: *const u8) -> usize {
    // SAFETY: the caller's NUL-terminated strings.
    unsafe {
        let r = bytes(reject);
        bytes(s).iter().take_while(|c| !r.contains(c)).count()
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _strdup(s: *const u8) -> *mut u8 {
    // SAFETY: the caller's NUL-terminated string.
    let n = unsafe { bytes(s).len() };
    let p = malloc(n + 1);
    if !p.is_null() {
        // SAFETY: n + 1 bytes each.
        unsafe { core::ptr::copy_nonoverlapping(s, p, n + 1) };
    }
    p
}

#[unsafe(no_mangle)]
pub extern "C" fn isspace(c: i32) -> i32 {
    i32::from(matches!(c, 0x20 | 0x09..=0x0d))
}

#[unsafe(no_mangle)]
pub extern "C" fn isxdigit(c: i32) -> i32 {
    i32::from(u8::try_from(c).is_ok_and(|b| b.is_ascii_hexdigit()))
}

/// The C rules of strtol: white space, a sign, a base prefix (0x for 16,
/// 0 for 8 when `base` is 0), digits; `end` past the last one used.
/// Returns (negative, magnitude, overflowed).
fn parse(s: *const u8, end: *mut *mut u8, base: i32, limit: u64) -> (bool, u64, bool) {
    // SAFETY: the caller's NUL-terminated string and optional end pointer.
    unsafe {
        let b = bytes(s);
        let mut i = 0;
        while i < b.len() && isspace(i32::from(b[i])) != 0 {
            i += 1;
        }
        let negative = b.get(i) == Some(&b'-');
        if matches!(b.get(i), Some(b'-' | b'+')) {
            i += 1;
        }
        let mut base = base as u64;
        let hex_prefix = b.get(i) == Some(&b'0') && matches!(b.get(i + 1), Some(b'x' | b'X'));
        if (base == 0 || base == 16)
            && hex_prefix
            && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
        {
            i += 2;
            base = 16;
        } else if base == 0 {
            base = if b.get(i) == Some(&b'0') { 8 } else { 10 };
        }
        let start = i;
        let (mut v, mut over) = (0u64, false);
        while let Some(d) = b.get(i).and_then(|&c| (c as char).to_digit(36)) {
            if u64::from(d) >= base {
                break;
            }
            match v.checked_mul(base).and_then(|x| x.checked_add(u64::from(d))) {
                Some(x) if x <= limit => v = x,
                _ => over = true,
            }
            i += 1;
        }
        if !end.is_null() {
            *end = if i == start { s.cast_mut() } else { s.add(i).cast_mut() };
        }
        (negative, v, over)
    }
}

const ERANGE: i32 = 34;

#[unsafe(no_mangle)]
pub extern "C" fn _strtoi64(s: *const u8, end: *mut *mut u8, base: i32) -> i64 {
    let (negative, v, over) = parse(s, end, base, u64::MAX);
    if negative {
        if over || v > i64::MAX as u64 + 1 {
            // SAFETY: errno.
            unsafe { *crate::stdio::_errno() = ERANGE };
            return i64::MIN;
        }
        (v as i64).wrapping_neg()
    } else if over || v > i64::MAX as u64 {
        // SAFETY: errno.
        unsafe { *crate::stdio::_errno() = ERANGE };
        i64::MAX
    } else {
        v as i64
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _strtoui64(s: *const u8, end: *mut *mut u8, base: i32) -> u64 {
    let (negative, v, over) = parse(s, end, base, u64::MAX);
    if over {
        // SAFETY: errno.
        unsafe { *crate::stdio::_errno() = ERANGE };
        return u64::MAX;
    }
    if negative { v.wrapping_neg() } else { v }
}

/// strtol (`long` is 32-bit on Windows).
#[unsafe(no_mangle)]
pub extern "C" fn strtol(s: *const u8, end: *mut *mut u8, base: i32) -> i32 {
    let v = _strtoi64(s, end, base);
    let clamped = v.clamp(i64::from(i32::MIN), i64::from(i32::MAX));
    if clamped != v {
        // Out of long's range: LONG_MAX or LONG_MIN and ERANGE.
        // SAFETY: errno.
        unsafe { *crate::stdio::_errno() = ERANGE };
    }
    clamped as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn strtoul(s: *const u8, end: *mut *mut u8, base: i32) -> u32 {
    let (negative, v, over) = parse(s, end, base, u64::from(u32::MAX));
    if over {
        // SAFETY: errno.
        unsafe { *crate::stdio::_errno() = ERANGE };
        return u32::MAX;
    }
    if negative { (v as u32).wrapping_neg() } else { v as u32 }
}

#[unsafe(no_mangle)]
pub extern "C" fn atoi(s: *const u8) -> i32 {
    strtol(s, null_mut(), 10)
}

// ---- Wide strings ---------------------------------------------------------------

fn wlen(s: *const u16) -> usize {
    let mut n = 0;
    // SAFETY: the caller's NUL-terminated wide string.
    unsafe {
        while *s.add(n) != 0 {
            n += 1;
        }
    }
    n
}

#[unsafe(no_mangle)]
pub extern "C" fn wcslen(s: *const u16) -> usize {
    wlen(s)
}

#[unsafe(no_mangle)]
pub extern "C" fn wcscmp(a: *const u16, b: *const u16) -> i32 {
    // SAFETY: the caller's NUL-terminated wide strings.
    unsafe {
        let mut i = 0;
        loop {
            let (x, y) = (*a.add(i), *b.add(i));
            if x != y {
                return i32::from(x) - i32::from(y);
            }
            if x == 0 {
                return 0;
            }
            i += 1;
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wcscpy(dst: *mut u16, src: *const u16) -> *mut u16 {
    // SAFETY: the caller's string and a buffer that holds it.
    unsafe { core::ptr::copy(src, dst, wlen(src) + 1) };
    dst
}

#[unsafe(no_mangle)]
pub extern "C" fn wcsstr(haystack: *const u16, needle: *const u16) -> *mut u16 {
    // SAFETY: the caller's NUL-terminated wide strings.
    unsafe {
        let h = core::slice::from_raw_parts(haystack, wlen(haystack));
        let n = core::slice::from_raw_parts(needle, wlen(needle));
        if n.is_empty() {
            return haystack.cast_mut();
        }
        h.windows(n.len()).position(|w| w == n).map_or(null_mut(), |i| haystack.add(i).cast_mut())
    }
}

/// wcstombs(dst, src, n): UTF-16 to the multibyte code page (UTF-8 here);
/// without `dst`, the length needed.
#[unsafe(no_mangle)]
pub extern "C" fn wcstombs(dst: *mut u8, src: *const u16, n: usize) -> usize {
    // SAFETY: the caller's NUL-terminated wide string.
    let s = unsafe { core::slice::from_raw_parts(src, wlen(src)) };
    let mut at = 0;
    for c in char::decode_utf16(s.iter().copied()) {
        let mut b = [0u8; 4];
        let e = c.unwrap_or(char::REPLACEMENT_CHARACTER).encode_utf8(&mut b);
        if !dst.is_null() {
            if at + e.len() > n {
                break;
            }
            // SAFETY: within the caller's `n` bytes.
            unsafe { core::ptr::copy_nonoverlapping(e.as_ptr(), dst.add(at), e.len()) };
        }
        at += e.len();
    }
    if !dst.is_null() && at < n {
        // SAFETY: room for the terminator.
        unsafe { *dst.add(at) = 0 };
    }
    at
}

// ---- Locale, errors, signals, time, locks -------------------------------------------

/// struct lconv of the "C" locale: ten string fields ("." and empty), then
/// the CHAR_MAX fields; zero-filled after (later CRT versions' wide fields).
#[repr(C)]
pub struct Lconv {
    strings: [*const u8; 10],
    chars: [u8; 8],
    rest: [usize; 8],
}

static mut LCONV: Lconv = Lconv { strings: [core::ptr::null(); 10], chars: [127; 8], rest: [0; 8] };

#[unsafe(no_mangle)]
pub extern "C" fn localeconv() -> *mut Lconv {
    // SAFETY: our static; the strings are 'static.
    unsafe {
        let l = &mut *(&raw mut LCONV);
        l.strings = [b"\0".as_ptr(); 10];
        l.strings[0] = b".\0".as_ptr();
        &raw mut LCONV
    }
}

/// ___lc_codepage_func: the "C" locale's code page (none: 0).
#[unsafe(no_mangle)]
pub extern "C" fn ___lc_codepage_func() -> u32 {
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn ___mb_cur_max_func() -> i32 {
    1
}

/// __mb_cur_max: the exported variable behind MB_CUR_MAX (the C locale's:
/// one byte).
#[unsafe(no_mangle)]
pub static __mb_cur_max: i32 = 1;

/// __p___mb_cur_max: the address of `__mb_cur_max`, which mingw-w64's
/// i686 headers read MB_CUR_MAX through. Ours is the C locale's 1 for
/// the life of the process and nothing writes it.
#[unsafe(no_mangle)]
pub extern "C" fn __p___mb_cur_max() -> *mut i32 {
    (&raw const __mb_cur_max).cast_mut()
}

/// _ismbblead(c): whether `c` is the lead byte of a multibyte character
/// in the multibyte code page. Ours is single-byte (as `__mb_cur_max`
/// says; on en-US Windows it is ANSI 1252): no byte leads one, 0.
/// mingw's WinMain entry calls it to skip the program's name.
#[unsafe(no_mangle)]
pub extern "C" fn _ismbblead(_c: u32) -> i32 {
    0
}

/// perror(s): "s: <strerror(errno)>" on stderr (just the message if `s`
/// is NULL or empty).
#[unsafe(no_mangle)]
pub extern "C" fn perror(s: *const u8) {
    // SAFETY: the caller's NUL-terminated string; strerror's static text.
    unsafe {
        if !s.is_null() && *s != 0 {
            crate::stdio::write_stderr(crate::c_str(s));
            crate::stdio::write_stderr(b": ");
        }
        crate::stdio::write_stderr(crate::c_str(strerror(*crate::stdio::_errno())));
    }
    crate::stdio::write_stderr(b"\n");
}

/// msvcrt's error texts, indexed by errno: the ones Windows' msvcrt.dll
/// prints (black-box: "Not enough space", "Resource device", "Filename
/// too long", ...; msvcrt_test checks them against strerror, and they
/// are to be confirmed on Windows by its run there); numbers without an
/// errno are "Unknown error". (Wine's msvcrt has the same table with
/// glibc's texts.)
const ERROR_TEXTS: [&[u8]; 44] = [
    b"No error\0",
    b"Operation not permitted\0",
    b"No such file or directory\0",
    b"No such process\0",
    b"Interrupted function call\0",
    b"Input/output error\0",
    b"No such device or address\0",
    b"Arg list too long\0",
    b"Exec format error\0",
    b"Bad file descriptor\0",
    b"No child processes\0",
    b"Resource temporarily unavailable\0",
    b"Not enough space\0",
    b"Permission denied\0",
    b"Bad address\0",
    b"Unknown error\0",
    b"Resource device\0",
    b"File exists\0",
    b"Improper link\0",
    b"No such device\0",
    b"Not a directory\0",
    b"Is a directory\0",
    b"Invalid argument\0",
    b"Too many open files in system\0",
    b"Too many open files\0",
    b"Inappropriate I/O control operation\0",
    b"Unknown error\0",
    b"File too large\0",
    b"No space left on device\0",
    b"Invalid seek\0",
    b"Read-only file system\0",
    b"Too many links\0",
    b"Broken pipe\0",
    b"Domain error\0",
    b"Result too large\0",
    b"Unknown error\0",
    b"Resource deadlock avoided\0",
    b"Unknown error\0",
    b"Filename too long\0",
    b"No locks available\0",
    b"Function not implemented\0",
    b"Directory not empty\0",
    b"Illegal byte sequence\0",
    b"Unknown error\0",
];

/// The table of `char *` msvcrt exports as data (pointers into
/// ERROR_TEXTS, which never change).
#[repr(transparent)]
pub struct ErrorList([*const u8; 44]);

// SAFETY: read-only pointers to static text.
unsafe impl Sync for ErrorList {}

/// _sys_errlist: the error texts (the last one for numbers past the
/// list, which strerror uses too).
#[unsafe(no_mangle)]
pub static _sys_errlist: ErrorList = {
    let mut list = [core::ptr::null(); 44];
    let mut i = 0;
    while i < 44 {
        list[i] = ERROR_TEXTS[i].as_ptr();
        i += 1;
    }
    ErrorList(list)
};

/// _sys_nerr: the number of errno texts (the "Unknown error" after them
/// not counted).
#[unsafe(no_mangle)]
pub static _sys_nerr: i32 = 43;

/// strerror: _sys_errlist's text, "Unknown error" past it.
#[unsafe(no_mangle)]
pub extern "C" fn strerror(e: i32) -> *const u8 {
    let i = usize::try_from(e).ok().filter(|&i| i < 43).unwrap_or(43);
    ERROR_TEXTS[i].as_ptr()
}

/// rand_s(*randomValue): 32 random bits from the system's generator
/// (bcryptprimitives' ProcessPrng, loaded on first use: msvcrt does not
/// import it, so programs that never ask need not ship it); EINVAL for a
/// null pointer. Without the generator the call is recorded and gives
/// ENOMEM (no value).
#[unsafe(no_mangle)]
pub extern "C" fn rand_s(value: *mut u32) -> i32 {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static PRNG: AtomicUsize = AtomicUsize::new(0);
    if value.is_null() {
        return 22; // EINVAL
    }
    let mut f = PRNG.load(Ordering::Acquire);
    if f == 0 {
        let dll: [u16; 21] = {
            let mut w = [0u16; 21];
            for (d, &b) in w.iter_mut().zip(b"bcryptprimitives.dll") {
                *d = b.into();
            }
            w
        };
        // SAFETY: a NUL-terminated name, then the module's export by a
        // NUL-terminated name; the module stays loaded.
        f = unsafe {
            let module = LoadLibraryW(dll.as_ptr());
            if module == 0 { 0 } else { GetProcAddress(module, c"ProcessPrng".as_ptr().cast()) }
        };
        if f == 0 {
            crate::missing(b"msvcrt.dll!rand_s(no bcryptprimitives.dll!ProcessPrng)", 0);
            return 12; // ENOMEM
        }
        PRNG.store(f, Ordering::Release);
    }
    // SAFETY: ProcessPrng(Data, Length), documented; it always succeeds.
    let prng =
        unsafe { core::mem::transmute::<usize, extern "system" fn(*mut u8, usize) -> i32>(f) };
    prng(value.cast(), 4);
    0
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> usize;
    fn GetProcAddress(module: usize, name: *const u8) -> usize;
}

/// raise(sig): no signal handlers run on gala; SIGABRT (22) and the rest
/// end the process like an unhandled signal (exit code 3).
#[unsafe(no_mangle)]
pub extern "C" fn raise(sig: i32) -> i32 {
    crate::missing(b"msvcrt.dll!raise", sig as u64);
    crate::_exit(3)
}

/// _time64: seconds since 1970 (and stored if `t` is given).
#[unsafe(no_mangle)]
pub extern "C" fn _time64(t: *mut i64) -> i64 {
    let mut ft = 0u64;
    // SAFETY: a valid output pointer.
    unsafe { GetSystemTimeAsFileTime(&mut ft) };
    let now = (ft / 10_000_000) as i64 - 11_644_473_600;
    if !t.is_null() {
        // SAFETY: the caller's output pointer.
        unsafe { *t = now };
    }
    now
}

/// _lock/_unlock: the CRT's internal locks. gala's runtime keeps its own
/// (heap, exit list), so these have nothing to guard.
#[unsafe(no_mangle)]
pub extern "C" fn _lock(_which: i32) {}

#[unsafe(no_mangle)]
pub extern "C" fn _unlock(_which: i32) {}

// ---- Character classes (the "C" locale: ASCII) ----

macro_rules! ctype {
    ($($name:ident: $test:expr;)*) => {$(
        #[unsafe(no_mangle)]
        pub extern "C" fn $name(c: i32) -> i32 {
            let f: fn(u8) -> bool = $test;
            i32::from(u8::try_from(c).is_ok_and(f))
        }
    )*};
}

ctype! {
    isalnum: |b| b.is_ascii_alphanumeric();
    isalpha: |b| b.is_ascii_alphabetic();
    iscntrl: |b| b.is_ascii_control();
    isdigit: |b| b.is_ascii_digit();
    isgraph: |b| b.is_ascii_graphic();
    islower: |b| b.is_ascii_lowercase();
    isprint: |b| b.is_ascii_graphic() || b == b' ';
    ispunct: |b| b.is_ascii_punctuation();
    isupper: |b| b.is_ascii_uppercase();
}

// ---- Strings ----

/// Compares at most `n` bytes ignoring ASCII case.
fn compare_ci(a: *const u8, b: *const u8, n: usize) -> i32 {
    for i in 0..n {
        // SAFETY: the caller's NUL-terminated strings (we stop at a NUL).
        let (x, y) = unsafe { (*a.add(i), *b.add(i)) };
        let (x, y) = (x.to_ascii_lowercase(), y.to_ascii_lowercase());
        if x != y || x == 0 {
            return i32::from(x) - i32::from(y);
        }
    }
    0
}

/// strcoll(a, b): in the "C" locale (the only one), strcmp.
#[unsafe(no_mangle)]
pub extern "C" fn strcoll(a: *const u8, b: *const u8) -> i32 {
    crate::strcmp(a, b)
}

/// _difftime64(end, start) / _difftime32: seconds between two times.
#[unsafe(no_mangle)]
pub extern "C" fn _difftime64(end: i64, start: i64) -> f64 {
    end as f64 - start as f64
}

/// difftime: with the architecture's time_t (`time.rs`).
#[unsafe(no_mangle)]
pub extern "C" fn difftime(end: crate::time::TimeT, start: crate::time::TimeT) -> f64 {
    _difftime64(crate::time::to_i64(end), crate::time::to_i64(start))
}

#[unsafe(no_mangle)]
pub extern "C" fn _difftime32(end: i32, start: i32) -> f64 {
    f64::from(end) - f64::from(start)
}

/// _strlwr(s): ASCII letters lowered in place; `s`.
#[unsafe(no_mangle)]
pub extern "C" fn _strlwr(s: *mut u8) -> *mut u8 {
    let mut p = s;
    // SAFETY: the caller's NUL-terminated string.
    unsafe {
        while *p != 0 {
            *p = (*p).to_ascii_lowercase();
            p = p.add(1);
        }
    }
    s
}

#[unsafe(no_mangle)]
pub extern "C" fn _stricmp(a: *const u8, b: *const u8) -> i32 {
    compare_ci(a, b, usize::MAX)
}

#[unsafe(no_mangle)]
pub extern "C" fn _strnicmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    compare_ci(a, b, n)
}

#[unsafe(no_mangle)]
pub extern "C" fn wcsncmp(a: *const u16, b: *const u16, n: usize) -> i32 {
    for i in 0..n {
        // SAFETY: the caller's NUL-terminated strings.
        let (x, y) = unsafe { (*a.add(i), *b.add(i)) };
        if x != y || x == 0 {
            return i32::from(x) - i32::from(y);
        }
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn _wcsnicmp(a: *const u16, b: *const u16, n: usize) -> i32 {
    let lower = |c: u16| if (0x41..=0x5a).contains(&c) { c + 32 } else { c };
    for i in 0..n {
        // SAFETY: the caller's NUL-terminated strings.
        let (x, y) = unsafe { (lower(*a.add(i)), lower(*b.add(i))) };
        if x != y || x == 0 {
            return i32::from(x) - i32::from(y);
        }
    }
    0
}

/// strtok's position (per process here; per thread in the CRT).
static mut STRTOK: *mut u8 = core::ptr::null_mut();

/// strtok(s, delimiters): the next token; s null continues the last.
#[unsafe(no_mangle)]
pub extern "C" fn strtok(s: *mut u8, delimiters: *const u8) -> *mut u8 {
    // SAFETY: the caller's NUL-terminated, writable string and delimiters.
    unsafe {
        let delims = crate::c_str(delimiters);
        let mut p = if s.is_null() { *(&raw const STRTOK) } else { s };
        if p.is_null() {
            return p;
        }
        while *p != 0 && delims.contains(&*p) {
            p = p.add(1);
        }
        if *p == 0 {
            *(&raw mut STRTOK) = core::ptr::null_mut();
            return core::ptr::null_mut();
        }
        let token = p;
        while *p != 0 && !delims.contains(&*p) {
            p = p.add(1);
        }
        if *p == 0 {
            *(&raw mut STRTOK) = core::ptr::null_mut();
        } else {
            *p = 0;
            *(&raw mut STRTOK) = p.add(1);
        }
        token
    }
}

/// bsearch(key, base, count, size, compare).
#[unsafe(no_mangle)]
pub extern "C" fn bsearch(
    key: *const u8,
    base: *const u8,
    count: usize,
    size: usize,
    compare: extern "C" fn(*const u8, *const u8) -> i32,
) -> *mut u8 {
    let (mut lo, mut hi) = (0usize, count);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        // SAFETY: inside the caller's array of `count` elements.
        let item = unsafe { base.add(mid * size) };
        match compare(key, item) {
            0 => return item.cast_mut(),
            c if c < 0 => hi = mid,
            _ => lo = mid + 1,
        }
    }
    core::ptr::null_mut()
}

/// atof(s): leading white space, then a decimal number (0.0 if none).
/// strtod(s, end): leading whitespace, then a decimal number (see
/// scan::float); `*end` after it (or `s` if there is none). Overflow gives
/// +-HUGE_VAL and underflow 0, both with errno ERANGE.
#[unsafe(no_mangle)]
pub extern "C" fn strtod(s: *const u8, end: *mut *mut u8) -> f64 {
    const ERANGE: i32 = 34;
    // SAFETY: the caller's NUL-terminated string.
    let text = unsafe { crate::c_str(s) };
    let start = text
        .iter()
        .position(|&c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
        .unwrap_or(text.len());
    let (v, used) = match crate::scan::float(&text[start..], usize::MAX) {
        Some((v, n)) => (v, start + n),
        None => (0.0, 0),
    };
    if !end.is_null() {
        // SAFETY: the caller's output pointer; `used` is inside the string.
        unsafe { *end = s.add(used).cast_mut() };
    }
    let nonzero_digits = text[start..start + used.saturating_sub(start)]
        .iter()
        .take_while(|c| !matches!(c, b'e' | b'E'))
        .any(|c| matches!(c, b'1'..=b'9'));
    if v.is_infinite() || (v == 0.0 && nonzero_digits) {
        // SAFETY: the process's errno.
        unsafe { *crate::stdio::_errno() = ERANGE };
    }
    v
}

#[unsafe(no_mangle)]
pub extern "C" fn atof(s: *const u8) -> f64 {
    // SAFETY: the caller's NUL-terminated string.
    let text = unsafe { crate::c_str(s) };
    let start =
        text.iter().position(|&c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r')).unwrap_or(text.len());
    crate::scan::float(&text[start..], usize::MAX).map_or(0.0, |(v, _)| v)
}

/// mbstowcs(dst, src, n): UTF-8 (the ANSI code page) to UTF-16; with a
/// null `dst`, the length needed.
#[unsafe(no_mangle)]
pub extern "C" fn mbstowcs(dst: *mut u16, src: *const u8, n: usize) -> usize {
    // SAFETY: the caller's NUL-terminated string.
    let Ok(text) = core::str::from_utf8(unsafe { crate::c_str(src) }) else { return usize::MAX };
    let mut count = 0;
    for c in text.encode_utf16() {
        if !dst.is_null() {
            if count >= n {
                return count;
            }
            // SAFETY: count < n characters of the caller's buffer.
            unsafe { *dst.add(count) = c };
        }
        count += 1;
    }
    if !dst.is_null() && count < n {
        // SAFETY: as above.
        unsafe { *dst.add(count) = 0 };
    }
    count
}

/// wcschr(s, c): the first `c` in `s` (its terminator if `c` is 0).
#[unsafe(no_mangle)]
pub extern "C" fn wcschr(s: *const u16, c: u16) -> *mut u16 {
    let mut i = 0;
    loop {
        // SAFETY: the caller's NUL-terminated wide string.
        let x = unsafe { *s.add(i) };
        if x == c {
            return s.wrapping_add(i).cast_mut();
        }
        if x == 0 {
            return null_mut();
        }
        i += 1;
    }
}

/// wcsrchr(s, c): the last `c` in `s` (its terminator if `c` is 0), null
/// if it holds none (`msvcrt_test`).
#[unsafe(no_mangle)]
pub extern "C" fn wcsrchr(s: *const u16, c: u16) -> *mut u16 {
    let mut found = null_mut();
    let mut i = 0;
    loop {
        // SAFETY: the caller's NUL-terminated wide string.
        let x = unsafe { *s.add(i) };
        if x == c {
            found = s.wrapping_add(i).cast_mut();
        }
        if x == 0 {
            return found;
        }
        i += 1;
    }
}

/// _ultoa(value, buffer, radix): `value` (an unsigned long: 32 bits) in
/// `radix` (2 to 36, lower-case digits).
#[unsafe(no_mangle)]
pub extern "C" fn _ultoa(value: u32, buf: *mut u8, radix: i32) -> *mut u8 {
    if !(2..=36).contains(&radix) || buf.is_null() {
        return buf;
    }
    let digits = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut tmp = [0u8; 33];
    let (mut n, mut v) = (0, value);
    loop {
        tmp[n] = digits[(v % radix as u32) as usize];
        n += 1;
        v /= radix as u32;
        if v == 0 {
            break;
        }
    }
    for i in 0..n {
        // SAFETY: the caller's buffer (33 bytes suffice for any radix).
        unsafe { *buf.add(i) = tmp[n - 1 - i] };
    }
    // SAFETY: as above.
    unsafe { *buf.add(n) = 0 };
    buf
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn CreateThread(
        attributes: *mut core::ffi::c_void,
        stack: usize,
        start: usize,
        arg: *mut core::ffi::c_void,
        flags: u32,
        id: *mut u32,
    ) -> *mut core::ffi::c_void;
    fn ExitThread(code: u32) -> !;
}

/// _beginthreadex(security, stack_size, start_address, arglist,
/// initflag, thrdaddr): CreateThread (the start routine has the same
/// shape); 0 on failure.
#[unsafe(no_mangle)]
pub extern "C" fn _beginthreadex(
    security: *mut core::ffi::c_void,
    stack: u32,
    start: usize,
    arg: *mut core::ffi::c_void,
    flags: u32,
    id: *mut u32,
) -> usize {
    if start == 0 {
        // SAFETY: errno.
        unsafe { *crate::stdio::_errno() = 22 }; // EINVAL
        return 0;
    }
    // SAFETY: a plain call with the caller's arguments.
    unsafe { CreateThread(security, stack as usize, start, arg, flags, id) as usize }
}

/// _endthreadex(retval): ends the calling thread with that exit code.
#[unsafe(no_mangle)]
pub extern "C" fn _endthreadex(code: u32) -> ! {
    // SAFETY: a plain call.
    unsafe { ExitThread(code) }
}

/// __dllonexit(func, pbegin, pend): `_onexit` for a DLL's own table
/// [*pbegin, *pend), grown with realloc; returns `func` (NULL if it
/// cannot grow).
#[unsafe(no_mangle)]
pub extern "C" fn __dllonexit(func: usize, begin: *mut *mut usize, end: *mut *mut usize) -> usize {
    if begin.is_null() || end.is_null() {
        return 0;
    }
    // SAFETY: the caller's table pointers; the table came from malloc.
    unsafe {
        // Entries are pointers: 4 bytes each on x86, 8 on x64.
        let count = ((*end) as usize - (*begin) as usize) / size_of::<usize>();
        let grown =
            crate::heap::realloc((*begin).cast(), (count + 1) * size_of::<usize>()).cast::<usize>();
        if grown.is_null() {
            return 0;
        }
        *grown.add(count) = func;
        *begin = grown;
        *end = grown.add(count + 1);
    }
    func
}
