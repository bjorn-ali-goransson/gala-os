//! The C runtime's strings, numbers and sorting, and what the compiler's
//! VCRUNTIME140.dll exports of them: by the C standard, in the C locale.

use core::arch::{asm, global_asm};
use core::ptr::{copy_nonoverlapping, null, swap_nonoverlapping, write_bytes};

// `compiler.rs` has these for this DLL's own code; here programs get them.
global_asm!(
    ".section .drectve, \"yni\"",
    ".ascii \" /EXPORT:memcpy /EXPORT:memmove /EXPORT:memset /EXPORT:memcmp\"",
    ".text",
);

/// The bytes of a caller's string without its zero (null: none).
///
/// # Safety
/// `s` is null or ends with a zero.
pub unsafe fn bytes<'a>(s: *const u8) -> &'a [u8] {
    if s.is_null() {
        return &[];
    }
    // SAFETY: the caller's string.
    unsafe { core::slice::from_raw_parts(s, crate::ucrt::strlen(s)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memchr(s: *const u8, c: i32, n: usize) -> *const u8 {
    for i in 0..n {
        // SAFETY: the caller's `n` bytes, up to the one looked for.
        unsafe {
            if s.add(i).read() == c as u8 {
                return s.add(i);
            }
        }
    }
    null()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strchr(s: *const u8, c: i32) -> *const u8 {
    // SAFETY: the caller's string and its zero.
    unsafe { memchr(s, c, bytes(s).len() + 1) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strrchr(s: *const u8, c: i32) -> *const u8 {
    // SAFETY: the caller's string and its zero.
    unsafe {
        let n = bytes(s).len();
        let mut all = (0..=n).rev().map(|i| s.add(i));
        all.find(|p| p.read() == c as u8).unwrap_or(null())
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strcmp(a: *const u8, b: *const u8) -> i32 {
    let mut n = 0;
    loop {
        // SAFETY: the caller's strings.
        let (x, y) = unsafe { (a.add(n).read(), b.add(n).read()) };
        if x != y || x == 0 {
            return i32::from(x > y) - i32::from(x < y);
        }
        n += 1;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strcpy(to: *mut u8, from: *const u8) -> *mut u8 {
    // SAFETY: the caller's room for the string and its zero.
    unsafe { copy_nonoverlapping(from, to, bytes(from).len() + 1) };
    to
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strcat(to: *mut u8, from: *const u8) -> *mut u8 {
    // SAFETY: the caller's room behind its string.
    unsafe { strcpy(to.add(bytes(to).len()), from) };
    to
}

/// The rest of the `n` bytes becomes zeros.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strncpy(to: *mut u8, from: *const u8, n: usize) -> *mut u8 {
    // SAFETY: the caller's `n` bytes; its string up to them.
    unsafe {
        let mut i = 0;
        while i < n && from.add(i).read() != 0 {
            to.add(i).write(from.add(i).read());
            i += 1;
        }
        write_bytes(to.add(i), 0, n - i);
    }
    to
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strspn(s: *const u8, set: *const u8) -> usize {
    // SAFETY: the caller's strings.
    let (s, set) = unsafe { (bytes(s), bytes(set)) };
    s.iter().position(|b| !set.contains(b)).unwrap_or(s.len())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strcspn(s: *const u8, set: *const u8) -> usize {
    // SAFETY: the caller's strings.
    let (s, set) = unsafe { (bytes(s), bytes(set)) };
    s.iter().position(|b| set.contains(b)).unwrap_or(s.len())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wcslen(s: *const u16) -> usize {
    // SAFETY: the caller's string.
    unsafe { crate::nt::wide(s).len() }
}

#[unsafe(no_mangle)]
pub extern "C" fn isspace(c: i32) -> i32 {
    8 * i32::from(matches!(c, 9..=13 | 32)) // _SPACE
}

#[unsafe(no_mangle)]
pub extern "C" fn tolower(c: i32) -> i32 {
    if (0x41..=0x5a).contains(&c) { c + 32 } else { c }
}

#[unsafe(no_mangle)]
pub extern "C" fn toupper(c: i32) -> i32 {
    if (0x61..=0x7a).contains(&c) { c - 32 } else { c }
}

// --- Numbers ------------------------------------------------------------------

/// The longest beginning of `text` that is a number of `strtod`'s, and how
/// many bytes that is.
pub fn float(text: &[u8]) -> Option<(f64, usize)> {
    let digits = |from: usize| {
        text.get(from..).map_or(0, |t| t.iter().take_while(|b| b.is_ascii_digit()).count())
    };
    let sign = usize::from(matches!(text.first(), Some(b'+' | b'-')));
    for word in [&b"infinity"[..], b"inf", b"nan"] {
        let there = text.get(sign..sign + word.len());
        if there.is_some_and(|t| t.eq_ignore_ascii_case(word)) {
            let v = if word == b"nan" { f64::NAN } else { f64::INFINITY };
            return Some((if text[0] == b'-' { -v } else { v }, sign + word.len()));
        }
    }
    let whole = digits(sign);
    let mut n = sign + whole;
    let part = if text.get(n) == Some(&b'.') { digits(n + 1) } else { 0 };
    if whole + part == 0 {
        return None;
    }
    n += if text.get(n) == Some(&b'.') { 1 + part } else { 0 };
    if let Some(b'e' | b'E') = text.get(n) {
        let sign = usize::from(matches!(text.get(n + 1), Some(b'+' | b'-')));
        let count = digits(n + 1 + sign);
        n += if count > 0 { 1 + sign + count } else { 0 };
    }
    Some((core::str::from_utf8(&text[..n]).ok()?.parse().ok()?, n))
}

fn trimmed(text: &[u8]) -> &[u8] {
    let n = text.iter().position(|&b| isspace(b.into()) == 0).unwrap_or(text.len());
    &text[n..]
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn atof(s: *const u8) -> f64 {
    // SAFETY: the caller's string.
    float(trimmed(unsafe { bytes(s) })).map_or(0.0, |(v, _)| v)
}

/// What does not fit is the nearest that does, as the UCRT has it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn atoi(s: *const u8) -> i32 {
    // SAFETY: the caller's string.
    let text = trimmed(unsafe { bytes(s) });
    let sign = usize::from(matches!(text.first(), Some(b'+' | b'-')));
    let digits = text[sign..].iter().take_while(|b| b.is_ascii_digit());
    let v = digits.fold(0i64, |v, b| v.saturating_mul(10).saturating_add(i64::from(b - b'0')));
    let v = if text.first() == Some(&b'-') { -v } else { v };
    v.clamp(i32::MIN.into(), i32::MAX.into()) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn floor(x: f64) -> f64 {
    libm::floor(x)
}

#[unsafe(no_mangle)]
pub extern "C" fn ceil(x: f64) -> f64 {
    libm::ceil(x)
}

#[unsafe(no_mangle)]
pub extern "C" fn roundf(x: f32) -> f32 {
    libm::roundf(x)
}

#[unsafe(no_mangle)]
pub extern "C" fn sqrt(x: f64) -> f64 {
    let y;
    // SAFETY: SSE2 is every x64 processor's.
    unsafe { asm!("sqrtsd {}, {}", out(xmm_reg) y, in(xmm_reg) x, options(nomem, nostack)) };
    y
}

#[unsafe(no_mangle)]
pub extern "C" fn sqrtf(x: f32) -> f32 {
    let y;
    // SAFETY: as above.
    unsafe { asm!("sqrtss {}, {}", out(xmm_reg) y, in(xmm_reg) x, options(nomem, nostack)) };
    y
}

// --- Sorting --------------------------------------------------------------------

type Compare = extern "C" fn(*const u8, *const u8) -> i32;

/// Heapsort: no more memory, and no input makes it slow.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qsort(base: *mut u8, count: usize, size: usize, compare: Compare) {
    let at = |n: usize| base.wrapping_add(n * size);
    let sink = |mut root: usize, end: usize| {
        while 2 * root + 1 < end {
            let mut child = 2 * root + 1;
            if child + 1 < end && compare(at(child), at(child + 1)) < 0 {
                child += 1;
            }
            if compare(at(root), at(child)) >= 0 {
                return;
            }
            // SAFETY: two elements of the caller's array.
            unsafe { swap_nonoverlapping(at(root), at(child), size) };
            root = child;
        }
    };
    if size == 0 {
        return;
    }
    (0..count / 2).rev().for_each(|root| sink(root, count));
    for end in (1..count).rev() {
        // SAFETY: two elements of the caller's array.
        unsafe { swap_nonoverlapping(at(0), at(end), size) };
        sink(0, end);
    }
}

/// The environment's `name`, from the runtime's own copy.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn getenv(name: *const u8) -> *const u8 {
    // SAFETY: the caller's string; the runtime's list ends with a null.
    unsafe {
        let name = bytes(name);
        let mut at = crate::ucrt::_get_initial_narrow_environment();
        while !at.is_null() && !(*at).is_null() {
            let variable = bytes(*at);
            if variable.get(name.len()) == Some(&b'=')
                && variable[..name.len()].eq_ignore_ascii_case(name)
            {
                return (*at).add(name.len() + 1);
            }
            at = at.add(1);
        }
    }
    null()
}
