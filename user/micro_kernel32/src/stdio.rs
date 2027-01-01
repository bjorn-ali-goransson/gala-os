//! The C runtime's formatted text and files, by Microsoft's documentation
//! ("Format specification syntax", "scanf type field characters").
//!
//! Files have no buffers of their own: a call is a read or a write.

use crate::file::{CloseHandle, ReadFile, SetFilePointerEx, WriteFile};
use crate::string::{bytes, float, isspace};
use crate::*;
use core::fmt::Write;
use core::ptr::{null, null_mut};

/// The arguments of a `v...printf`: eight bytes each.
struct Arguments(*const u64);

impl Arguments {
    /// SAFETY: the caller of printf passed one more.
    unsafe fn next(&mut self) -> u64 {
        // SAFETY: above.
        unsafe {
            let v = self.0.read();
            self.0 = self.0.add(1);
            v
        }
    }
}

/// Text of a number, before it is padded: the longest is a double's 309
/// digits and 60 behind the point.
struct Number {
    text: [u8; 400],
    len: usize,
}

impl Write for Number {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for b in s.bytes() {
            *self.text.get_mut(self.len).ok_or(core::fmt::Error)? = b;
            self.len += 1;
        }
        Ok(())
    }
}

impl Number {
    fn text(&self) -> &[u8] {
        &self.text[..self.len]
    }

    fn drop_zeros(&mut self) {
        if self.text().contains(&b'.') {
            let kept = self.text().iter().rposition(|&b| b != b'0').unwrap_or(0);
            self.len = kept + usize::from(self.text[kept] != b'.');
        }
    }

    /// `v`, not negative, in the style of C's `kind`.
    fn float(&mut self, v: f64, kind: u8, precision: usize, sharp: bool) {
        let general = matches!(kind, b'g' | b'G');
        if !v.is_finite() {
            let _ = self.write_str(if v.is_nan() { "nan" } else { "inf" });
        } else if matches!(kind, b'f' | b'F') {
            let _ = write!(self, "{v:.precision$}");
        } else {
            let digits = if general { precision.max(1) - 1 } else { precision };
            let _ = write!(self, "{v:.digits$e}");
            // Rust's exponent has no plus and no leading zero.
            let e = self.text().iter().position(|&b| b == b'e').unwrap_or(self.len);
            let exponent = core::str::from_utf8(self.text().get(e + 1..).unwrap_or(&[]));
            let exponent = exponent.ok().and_then(|t| t.parse::<i32>().ok()).unwrap_or(0);
            let plain = general && (-4..=digits as i32).contains(&exponent);
            self.len = if plain { 0 } else { e };
            if plain {
                let digits = (digits as i32 - exponent) as usize;
                let _ = write!(self, "{v:.digits$}");
            }
            if general && !sharp {
                self.drop_zeros();
            }
            if !plain {
                let sign = if exponent < 0 { '-' } else { '+' };
                let _ = write!(self, "e{sign}{:02}", exponent.unsigned_abs());
            }
        }
        if kind.is_ascii_uppercase() {
            self.text.make_ascii_uppercase();
        }
    }
}

/// A format as it is read.
struct Format<'f>(&'f [u8]);

impl Format<'_> {
    fn next_if(&mut self, f: impl Fn(u8) -> bool) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        if !f(b) {
            return None;
        }
        self.0 = rest;
        Some(b)
    }

    fn number(&mut self) -> Option<i32> {
        let mut n = None;
        while let Some(d) = self.next_if(|b| b.is_ascii_digit()) {
            n = Some(n.unwrap_or(0i32).saturating_mul(10).saturating_add((d - b'0').into()));
        }
        n
    }
}

/// SAFETY: the arguments are what `format` asks for, as C demands.
unsafe fn print(out: &mut dyn FnMut(u8), format: &[u8], mut a: Arguments) {
    let mut f = Format(format);
    while let Some(b) = f.next_if(|_| true) {
        if b != b'%' {
            out(b);
            continue;
        }
        // - + space # 0
        let mut flags = [false; 5];
        while let Some(flag) = f.next_if(|b| b"-+ #0".contains(&b)) {
            flags[b"-+ #0".iter().position(|&b| b == flag).unwrap_or(0)] = true;
        }
        let [mut left, plus, space, sharp, mut zero] = flags;
        // SAFETY: a star asks for an argument.
        let mut count = |f: &mut Format<'_>| match f.next_if(|b| b == b'*') {
            Some(_) => Some(unsafe { a.next() } as i32),
            None => f.number(),
        };
        let width = count(&mut f).unwrap_or(0);
        left |= width < 0;
        let width = width.unsigned_abs() as usize;
        let precision = match f.next_if(|b| b == b'.') {
            Some(_) => usize::try_from(count(&mut f).unwrap_or(0)).ok(),
            None => None,
        };
        // A whole number's size: 4 without one (long is 32 bits).
        let (mut size, mut wide) = (4, false);
        while let Some(l) = f.next_if(|b| b"hlLjztwI".contains(&b)) {
            match l {
                b'h' => size = if size == 2 { 1 } else { 2 },
                b'l' if wide => size = 8,
                b'l' | b'w' => wide = true,
                b'L' => {}
                b'I' => size = if f.number() == Some(32) { 4 } else { 8 },
                _ => size = 8,
            }
        }
        let Some(kind) = f.next_if(|_| true) else { return };
        let mut number = Number { text: [0; 400], len: 0 };
        let (mut sign, mut one): (&[u8], _) = (b"", [0u8; 4]);
        let (mut body, mut letters): (&[u8], &[u16]) = (&[], &[]);
        let mut zeros = 0;
        // SAFETY: an argument for each specification.
        unsafe {
            match kind {
                b'%' => {
                    out(b'%');
                    continue;
                }
                b'd' | b'i' | b'u' | b'x' | b'X' | b'o' | b'p' => {
                    let raw = a.next();
                    let signed = matches!(kind, b'd' | b'i');
                    let shift = if kind == b'p' { 0 } else { 64 - 8 * size };
                    let v = if signed {
                        ((raw << shift) as i64 >> shift) as u64
                    } else {
                        raw << shift >> shift
                    };
                    let negative = signed && (v as i64) < 0;
                    let v = if negative { v.wrapping_neg() } else { v };
                    let _ = match kind {
                        b'x' => write!(number, "{v:x}"),
                        b'X' => write!(number, "{v:X}"),
                        b'p' => write!(number, "{v:016X}"),
                        b'o' => write!(number, "{v:o}"),
                        _ => write!(number, "{v}"),
                    };
                    if v == 0 && precision == Some(0) {
                        number.len = 0;
                    }
                    sign = match kind {
                        _ if negative => b"-",
                        _ if signed && plus => b"+",
                        _ if signed && space => b" ",
                        b'x' if sharp && v != 0 => b"0x",
                        b'X' if sharp && v != 0 => b"0X",
                        b'o' if sharp => b"0",
                        _ => b"",
                    };
                    zeros = precision.unwrap_or(0).saturating_sub(number.len);
                    zero &= precision.is_none();
                    body = number.text();
                }
                b'f' | b'F' | b'e' | b'E' | b'g' | b'G' => {
                    let v = f64::from_bits(a.next());
                    number.float(v.abs(), kind, precision.unwrap_or(6).min(60), sharp);
                    zero &= v.is_finite();
                    sign = match () {
                        () if v.is_sign_negative() => b"-",
                        () if plus => b"+",
                        () if space => b" ",
                        () => b"",
                    };
                    body = number.text();
                }
                b'c' if wide => {
                    let c = char::from_u32(u32::from(a.next() as u16)).unwrap_or('\u{fffd}');
                    body = c.encode_utf8(&mut one).as_bytes();
                }
                b'c' => {
                    one[0] = a.next() as u8;
                    body = &one[..1];
                }
                b's' | b'S' => {
                    let p = a.next() as *const u8;
                    let most = precision.unwrap_or(usize::MAX);
                    if p.is_null() {
                        body = &b"(null)"[..most.min(6)];
                    } else if wide || kind == b'S' {
                        letters = nt::wide(p.cast());
                        letters = &letters[..letters.len().min(most)];
                    } else {
                        // Not past the precision: it need not end there.
                        let n = (0..most).find(|&n| p.add(n).read() == 0).unwrap_or(most);
                        body = core::slice::from_raw_parts(p, n);
                    }
                    zero = false;
                }
                _ => {
                    missing("ucrt!printf: a format");
                    continue;
                }
            }
        }
        let letters = char::decode_utf16(letters.iter().copied());
        let length = body.len() + sign.len() + zeros + letters.clone().count();
        let padding = width.saturating_sub(length);
        if !left && !zero {
            (0..padding).for_each(|_| out(b' '));
        }
        sign.iter().for_each(|&b| out(b));
        (0..zeros + if zero && !left { padding } else { 0 }).for_each(|_| out(b'0'));
        body.iter().for_each(|&b| out(b));
        for c in letters {
            let c = c.unwrap_or('\u{fffd}');
            c.encode_utf8(&mut [0; 4]).bytes().for_each(&mut *out);
        }
        if left {
            (0..padding).for_each(|_| out(b' '));
        }
    }
}

/// vsprintf and its like. `options`: 1, the old vsnprintf (no zero where
/// the text just fits, -1 where it does not); 2, the standard's.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __stdio_common_vsprintf(
    options: u64,
    buffer: *mut u8,
    count: usize,
    format: *const u8,
    _locale: *const u8,
    arguments: *const u64,
) -> i32 {
    let mut n = 0usize;
    // SAFETY: the caller's buffer of `count` bytes, its format and what it
    // asks for.
    unsafe {
        let mut out = |b: u8| {
            if n < count && !buffer.is_null() {
                buffer.add(n).write(b);
            }
            n += 1;
        };
        print(&mut out, bytes(format), Arguments(arguments));
        if buffer.is_null() || count == 0 {
            return n as i32;
        }
        if n < count {
            buffer.add(n).write(0);
            return n as i32;
        }
        if options & 1 != 0 {
            return if n == count { n as i32 } else { -1 };
        }
        buffer.add(count - 1).write(0);
        if options & 2 != 0 { n as i32 } else { -1 }
    }
}

// --- Reading text ---------------------------------------------------------------

/// Whether `b` is in the set of a `%[...]`.
fn within(set: &[u8], b: u8) -> bool {
    (0..set.len()).any(|i| {
        let to = if i > 0 && set[i] == b'-' { set.get(i + 1) } else { None };
        set[i] == b || to.is_some_and(|&to| (set[i - 1]..=to).contains(&b))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __stdio_common_vsscanf(
    _options: u64,
    buffer: *const u8,
    _count: usize,
    format: *const u8,
    _locale: *const u8,
    mut arguments: *const *mut u8,
) -> i32 {
    // SAFETY: the caller's strings.
    let (text, format) = unsafe { (bytes(buffer), bytes(format)) };
    let (mut f, mut at, mut given) = (Format(format), 0, 0);
    let space = |b: &u8| isspace((*b).into()) != 0;
    let skipped = |at: usize| at + text[at..].iter().take_while(|b| space(b)).count();
    while let Some(b) = f.next_if(|_| true) {
        if space(&b) {
            at = skipped(at);
            continue;
        }
        if b != b'%' {
            if text.get(at) != Some(&b) {
                break;
            }
            at += 1;
            continue;
        }
        let ignored = f.next_if(|b| b == b'*').is_some();
        let width = f.number().unwrap_or(0) as usize;
        let mut size = 4;
        while let Some(l) = f.next_if(|b| b"hljztL".contains(&b)) {
            size = match (l, size) {
                (b'h', 2) => 1,
                (b'h', _) => 2,
                (b'l', 4) => 5, // long: 32 bits, but a double's
                _ => 8,
            };
        }
        let Some(kind) = f.next_if(|_| true) else { break };
        if !matches!(kind, b'c' | b'[' | b'n') {
            at = skipped(at);
        }
        let most = if width == 0 { usize::MAX } else { width };
        let rest = &text[at..text.len().min(at.saturating_add(most))];
        if rest.is_empty() && kind != b'n' {
            return if given == 0 { -1 } else { given };
        }
        let mut target = null_mut();
        if !ignored && kind != b'%' {
            // SAFETY: a pointer for each that is stored.
            unsafe {
                target = arguments.read();
                arguments = arguments.add(1);
            }
        }
        let store = |v: i64| {
            if ignored {
                return;
            }
            // SAFETY: the caller's variable of that size.
            unsafe {
                match size {
                    1 => target.write(v as u8),
                    2 => target.cast::<u16>().write_unaligned(v as u16),
                    8 => target.cast::<i64>().write_unaligned(v),
                    _ => target.cast::<i32>().write_unaligned(v as i32),
                }
            }
        };
        let copy = |taken: usize| {
            if ignored {
                return;
            }
            // SAFETY: the caller's buffer, which its format keeps within.
            unsafe {
                core::ptr::copy_nonoverlapping(rest.as_ptr(), target, taken);
                if kind != b'c' {
                    target.add(taken).write(0);
                }
            }
        };
        let used = match kind {
            b'%' if rest[0] == b'%' => {
                at += 1;
                continue;
            }
            b'n' => {
                store(at as i64);
                continue;
            }
            b'd' | b'i' | b'u' | b'x' | b'X' | b'o' => {
                let sign = usize::from(matches!(rest[0], b'+' | b'-'));
                let hex = matches!(rest[sign..], [b'0', b'x' | b'X', ..]);
                let (base, start) = match kind {
                    b'x' | b'X' | b'i' if hex => (16, sign + 2),
                    b'x' | b'X' => (16, sign),
                    b'o' => (8, sign),
                    b'i' if rest.get(sign) == Some(&b'0') => (8, sign),
                    _ => (10, sign),
                };
                let digits = rest[start..].iter().map_while(|&b| char::from(b).to_digit(base));
                let count = digits.clone().count();
                if count == 0 {
                    break;
                }
                let more = |v: i64, d: u32| v.wrapping_mul(base.into()).wrapping_add(d.into());
                let v = digits.fold(0i64, more);
                store(if rest[0] == b'-' { v.wrapping_neg() } else { v });
                start + count
            }
            b'f' | b'e' | b'g' | b'E' | b'G' => {
                let Some((v, count)) = float(rest) else { break };
                if size == 4 && !ignored {
                    // SAFETY: the caller's float.
                    unsafe { target.cast::<f32>().write_unaligned(v as f32) };
                } else if !ignored {
                    // SAFETY: the caller's double.
                    unsafe { target.cast::<f64>().write_unaligned(v) };
                }
                count
            }
            b'c' => {
                let count = width.max(1);
                if rest.len() < count {
                    break;
                }
                copy(count);
                count
            }
            b's' => {
                let count = rest.iter().position(space).unwrap_or(rest.len());
                copy(count);
                count
            }
            b'[' => {
                let other = f.next_if(|b| b == b'^').is_some();
                // A bracket that comes first is one of the set.
                let end = f.0.iter().skip(1).position(|&b| b == b']').map_or(f.0.len(), |n| n + 1);
                let set = &f.0[..end];
                f.0 = f.0.get(end + 1..).unwrap_or(&[]);
                let count = rest.iter().position(|&b| within(set, b) == other);
                let count = count.unwrap_or(rest.len());
                if count == 0 {
                    break;
                }
                copy(count);
                count
            }
            _ => {
                if kind != b'%' {
                    missing("ucrt!scanf: a format");
                }
                break;
            }
        };
        at += used;
        given += i32::from(!ignored);
    }
    given
}

// --- Files ------------------------------------------------------------------------

/// What a FILE* points at.
#[repr(C)]
pub struct File {
    handle: Handle,
    text: bool,
    append: bool,
}

fn file(handle: Handle, text: bool, append: bool) -> *mut File {
    let f: *mut File = ucrt::malloc(size_of::<File>()).cast();
    if !f.is_null() {
        // SAFETY: a block of that size.
        unsafe { f.write(File { handle, text, append }) };
    }
    f
}

/// stdin, stdout and stderr, made when they are asked for.
#[unsafe(no_mangle)]
pub extern "C" fn __acrt_iob_func(n: u32) -> *mut File {
    // SAFETY: the state's own; one thread.
    unsafe {
        let slot = (&raw mut (*state()).files).cast::<*mut File>().add(n.min(2) as usize);
        if (*slot).is_null() {
            *slot = file(console::GetStdHandle((n.min(2) + 10).wrapping_neg()), true, false);
        }
        *slot
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fopen(name: *const u8, mode: *const u8) -> *mut File {
    // SAFETY: the caller's strings.
    unsafe {
        let mode = bytes(mode);
        let plus = mode.contains(&b'+');
        let (access, disposition) = match mode.first() {
            Some(b'r') => (2, 3), // OPEN_EXISTING
            Some(b'w') => (1, 2), // CREATE_ALWAYS
            Some(b'a') => (1, 4), // OPEN_ALWAYS
            _ => return null_mut(),
        };
        let access = if plus { 3 } else { access } << 30;
        let handle = ansi::CreateFileA(name, access, 3, null(), disposition, 0x80, 0);
        if handle == INVALID_HANDLE {
            ucrt::_errno().write(2); // ENOENT
            return null_mut();
        }
        let f = file(handle, !mode.contains(&b'b'), mode[0] == b'a');
        if f.is_null() {
            CloseHandle(handle);
        }
        f
    }
}

/// (stdin, stdout and stderr stay.)
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fclose(f: *mut File) -> i32 {
    if f.is_null() {
        return -1;
    }
    // SAFETY: the caller's FILE.
    unsafe {
        if (*state()).files.contains(&f) {
            return 0;
        }
        let closed = CloseHandle((*f).handle);
        ucrt::free(f.cast());
        if closed == TRUE { 0 } else { -1 }
    }
}

/// SAFETY: `f` is an open FILE.
unsafe fn write(f: *mut File, data: &[u8]) -> bool {
    // SAFETY: above.
    unsafe {
        if (*f).append {
            SetFilePointerEx((*f).handle, 0, null_mut(), 2);
        }
        let whole = |part: &[u8]| {
            let mut done = 0;
            WriteFile((*f).handle, part.as_ptr(), part.len() as u32, &mut done, null()) == TRUE
        };
        if !(*f).text {
            return whole(data);
        }
        data.split_inclusive(|&b| b == b'\n').all(|line| match line.split_last() {
            Some((b'\n', rest)) => (rest.is_empty() || whole(rest)) && whole(b"\r\n"),
            _ => whole(line),
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fwrite(p: *const u8, size: usize, count: usize, f: *mut File) -> usize {
    let length = size.checked_mul(count).filter(|&n| n > 0 && !f.is_null());
    let Some(length) = length else { return 0 };
    // SAFETY: the caller's data and FILE.
    unsafe { if write(f, core::slice::from_raw_parts(p, length)) { count } else { 0 } }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fread(out: *mut u8, size: usize, count: usize, f: *mut File) -> usize {
    let length = size.checked_mul(count).filter(|&n| n > 0 && !f.is_null());
    let Some(length) = length else { return 0 };
    let mut n = 0;
    // SAFETY: the caller's buffer and FILE.
    unsafe {
        while n < length {
            let mut done = 0;
            let (part, room) = (out.add(n), (length - n).min(1 << 20) as u32);
            if ReadFile((*f).handle, part, room, &mut done, null()) == FALSE || done == 0 {
                break;
            }
            for i in 0..done as usize {
                // In a text file a line's end is one character.
                let b = part.add(i).read();
                if b != b'\r' || !(*f).text {
                    out.add(n).write(b);
                    n += 1;
                }
            }
        }
    }
    n / size
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __stdio_common_vfprintf(
    _options: u64,
    f: *mut File,
    format: *const u8,
    _locale: *const u8,
    arguments: *const u64,
) -> i32 {
    if f.is_null() {
        return -1;
    }
    let (mut part, mut n, mut all, mut good) = ([0u8; 64], 0, 0, true);
    // SAFETY: the caller's FILE, format and what it asks for.
    unsafe {
        let mut out = |b: u8| {
            part[n] = b;
            (n, all) = (n + 1, all + 1);
            if n == part.len() {
                good &= write(f, &part);
                n = 0;
            }
        };
        print(&mut out, bytes(format), Arguments(arguments));
        good &= n == 0 || write(f, &part[..n]);
    }
    if good { all } else { -1 }
}

/// Descriptors are handles here: the C runtime's own are not there.
#[unsafe(no_mangle)]
pub extern "C" fn _open_osfhandle(handle: isize, _flags: i32) -> i32 {
    handle as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn _fdopen(descriptor: i32, mode: *const u8) -> *mut File {
    // SAFETY: the caller's string.
    let text = unsafe { !bytes(mode).contains(&b'b') };
    file(descriptor as isize as usize, text, false)
}
