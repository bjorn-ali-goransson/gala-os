//! The C string functions ntdll exports beside the memory ones: programs
//! that run before their C runtime does call them here (Chromium's sandbox
//! looks up `_strnicmp` and `wcslen` by name in the child it patches).
//! Case is ASCII's only, as in Windows' ntdll. The case-blind comparisons
//! give the difference of the first two characters that differ; of the
//! others strcmp, strncmp and wcscmp give its sign only (x64's; x86's
//! ntdll differs in which do, and C promises the sign alone).
//!
//! The other C functions of Windows' ntdll (printf's family, conversions,
//! searching, copying) are missing here.

/// A character of either width, as an int.
trait Unit: Copy {
    fn int(self) -> i32;
}

impl Unit for u8 {
    fn int(self) -> i32 {
        i32::from(self)
    }
}

impl Unit for u16 {
    fn int(self) -> i32 {
        i32::from(self)
    }
}

fn lower(c: i32) -> i32 {
    if (0x41..=0x5a).contains(&c) { c + 0x20 } else { c }
}

fn same(c: i32) -> i32 {
    c
}

/// The difference of the first characters of `a` and `b` that differ as
/// `fold` sees them, among the first `n` and up to the end of the strings.
///
/// # Safety
/// Both are readable up to their NUL or for `n` characters.
unsafe fn compare<T: Unit>(a: *const T, b: *const T, n: usize, fold: fn(i32) -> i32) -> i32 {
    for i in 0..n {
        // SAFETY: neither string ended before `i`.
        let (x, y) = unsafe { (fold((*a.add(i)).int()), fold((*b.add(i)).int())) };
        if x != y || x == 0 {
            return x - y;
        }
    }
    0
}

macro_rules! comparisons {
    ($($name:ident($unit:ty $(, $n:ident)?) = $fold:ident $(.$sign:ident())?;)*) => {$(
        /// The C function.
        ///
        /// # Safety
        /// The strings are NUL-terminated, or have as many characters as
        /// are asked for.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(a: *const $unit, b: *const $unit $(, $n: usize)?) -> i32 {
            #[allow(unused_mut, unused_assignments)]
            let mut most = usize::MAX;
            $(most = $n;)?
            // SAFETY: forwarded to the caller.
            unsafe { compare(a, b, most, $fold) }$(.$sign())?
        }
    )*};
}

comparisons! {
    _stricmp(u8) = lower;
    _strcmpi(u8) = lower;
    _strnicmp(u8, n) = lower;
    strcmp(u8) = same.signum();
    strncmp(u8, n) = same.signum();
    _wcsicmp(u16) = lower;
    _wcsnicmp(u16, n) = lower;
    wcscmp(u16) = same.signum();
    wcsncmp(u16, n) = same;
}

/// wcslen
///
/// # Safety
/// `s` must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wcslen(s: *const u16) -> usize {
    let mut n = 0;
    // SAFETY: forwarded to the caller. Volatile so that this loop is not
    // itself turned into a call to wcslen.
    unsafe {
        while core::ptr::read_volatile(s.add(n)) != 0 {
            n += 1;
        }
    }
    n
}
