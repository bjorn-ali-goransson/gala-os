//! kernel32's locale and time functions, as the C runtime and the JVM use
//! them, with the results real Windows gives for the en-US locale in the
//! UTC time zone (documented contracts and the en-US locale data):
//!
//! - GetUserDefaultLCID/GetUserDefaultUILanguage: 0x409;
//!   GetSystemDefaultLCID: the machine's, installed and the LCID of
//!   GetSystemDefaultLocaleName (gala: 0x409); IsValidLocale;
//!   EnumSystemLocalesW lists "00000409".
//! - GetLocaleInfoW/A: decimal and thousands separators, ISO language and
//!   country names, the OEM code page, the reading layout (0, left to
//!   right; ODT's setup.exe asks it); counts include the NUL; a size
//!   query; ERROR_INSUFFICIENT_BUFFER; LOCALE_RETURN_NUMBER.
//! - LCMapStringW/A (upper and lower case), CompareStringW (linguistic
//!   order: "a" < "B", lower case first, NORM_IGNORECASE), lstrcmpW and
//!   lstrcmpiW and their ANSI forms (the same order), lstrlenW/A (0 for a null string),
//!   GetStringTypeW (CT_CTYPE1), IsDBCSLeadByte.
//! - GetDateFormatW/GetTimeFormatW with pictures and the short date.
//! - GetLocalTime matches GetSystemTime (UTC); GetDynamicTimeZoneInformation
//!   (UTC, TIME_ZONE_ID_UNKNOWN); SystemTimeToTzSpecificLocalTime and back;
//!   FileTimeToLocalFileTime/LocalFileTimeToFileTime, CompareFileTime.
//! - GetUserGeoID (244, United States), GetGeoInfoA (GEO_ISO2 "US").
//! - Get{User,System}PreferredUILanguages: en-US, by name or id.
//! - GetCPInfoExW of CP_ACP (the ANSI code page and its name).
//! - Code pages: GetCPInfo and GetCPInfoExW of the page asked about
//!   (MaxCharSize, '?' as the default, U+FFFD for UTF-8's Unicode
//!   default, the page's name; UTF-16 and an unknown number refused),
//!   IsValidCodePage, IsDBCSLeadByte(Ex), and MultiByteToWideChar /
//!   WideCharToMultiByte in the page they are given: 1252, 437 and
//!   20127's tables, every byte of a single-byte page a character and
//!   back again, UTF-8's U+FFFD for a bad byte without truncating,
//!   MB_ERR_INVALID_CHARS and WC_ERR_INVALID_CHARS refusing,
//!   MB_COMPOSITE, WC_COMPOSITECHECK, lpDefaultChar and
//!   lpUsedDefaultChar, the size query and the output too small.
//! - The narrow surface speaks the ANSI code page: GetEnvironmentVariableA
//!   of a wide value gives WideCharToMultiByte(CP_ACP)'s bytes.
//! - GetStringTypeW CT_CTYPE2 and CT_CTYPE3.
//! - The en-US Gregorian calendar: GetCalendarInfoEx (names, formats, the
//!   two-digit year window 2049, the era), EnumCalendarInfoExEx and
//!   EnumCalendarInfoW (by LCID: the era, as Delphi reads it);
//!   EnumTimeFormatsEx (with and without seconds), EnumDateFormatsExEx.
//! - FindNLSStringEx: starts with, ends with, first and last occurrence.
//! - GetNLSVersionEx: a version for COMPARE_STRING; ERROR_INSUFFICIENT_BUFFER
//!   for a wrong dwNLSVersionInfoSize, ERROR_INVALID_FLAGS for another
//!   function.
//!
//! Prints `kernel32_locale_test: ok` or exits with the number of the
//! failing check.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

type Bool = i32;
type Handle = *mut c_void;
type LocaleEnumProc = extern "system" fn(*const u16) -> Bool;
type LocaleEnumProcEx = extern "system" fn(*const u16, u32, isize) -> Bool;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetModuleHandleA(name: *const u8) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn GetSystemDefaultLocaleName(buf: *mut u16, size: i32) -> i32;
    fn IdnToAscii(flags: u32, unicode: *const u16, n: i32, ascii: *mut u16, size: i32) -> i32;
    fn GetNLSVersionEx(function: u32, locale: *const u16, info: *mut u32) -> i32;
    fn GetUserPreferredUILanguages(
        flags: u32,
        count: *mut u32,
        buf: *mut u16,
        len: *mut u32,
    ) -> Bool;
    fn GetSystemPreferredUILanguages(
        flags: u32,
        count: *mut u32,
        buf: *mut u16,
        len: *mut u32,
    ) -> Bool;
    fn GetCalendarInfoEx(
        locale: *const u16,
        calendar: u32,
        reserved: *const u16,
        kind: u32,
        data: *mut u16,
        len: i32,
        value: *mut u32,
    ) -> i32;
    fn EnumCalendarInfoW(
        callback: extern "system" fn(*const u16) -> Bool,
        lcid: u32,
        calendar: u32,
        kind: u32,
    ) -> Bool;
    fn EnumCalendarInfoExEx(
        callback: extern "system" fn(*const u16, u32, *const u16, isize) -> Bool,
        locale: *const u16,
        calendar: u32,
        reserved: *const u16,
        kind: u32,
        param: isize,
    ) -> Bool;
    fn EnumTimeFormatsEx(
        callback: extern "system" fn(*const u16, isize) -> Bool,
        locale: *const u16,
        flags: u32,
        param: isize,
    ) -> Bool;
    fn EnumDateFormatsExEx(
        callback: extern "system" fn(*const u16, u32, isize) -> Bool,
        locale: *const u16,
        flags: u32,
        param: isize,
    ) -> Bool;
    fn FindNLSStringEx(
        locale: *const u16,
        flags: u32,
        source: *const u16,
        source_len: i32,
        value: *const u16,
        value_len: i32,
        found: *mut i32,
        version: *mut c_void,
        reserved: *mut c_void,
        handle: isize,
    ) -> i32;
    fn GetLocaleInfoEx(name: *const u16, kind: u32, buf: *mut u16, size: i32) -> i32;
    fn GetCPInfoExW(code_page: u32, flags: u32, info: *mut u8) -> Bool;
    fn GetCPInfo(code_page: u32, info: *mut u8) -> Bool;
    fn IsValidCodePage(code_page: u32) -> Bool;
    fn IsDBCSLeadByteEx(code_page: u32, byte: u8) -> Bool;
    fn MultiByteToWideChar(
        code_page: u32,
        flags: u32,
        src: *const u8,
        src_len: i32,
        dst: *mut u16,
        dst_len: i32,
    ) -> i32;
    fn WideCharToMultiByte(
        code_page: u32,
        flags: u32,
        src: *const u16,
        src_len: i32,
        dst: *mut u8,
        dst_len: i32,
        default_char: *const u8,
        used_default: *mut Bool,
    ) -> i32;
    fn SetEnvironmentVariableW(name: *const u16, value: *const u16) -> Bool;
    fn GetEnvironmentVariableA(name: *const u8, buf: *mut u8, n: u32) -> u32;
    fn GetACP() -> u32;
    fn GetOEMCP() -> u32;
    fn GetLastError() -> u32;
    fn SetLastError(e: u32);
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn GetUserDefaultLCID() -> u32;
    fn GetSystemDefaultLCID() -> u32;
    fn GetUserDefaultUILanguage() -> u16;
    fn IsValidLocale(lcid: u32, flags: u32) -> Bool;
    fn EnumSystemLocalesW(f: LocaleEnumProc, flags: u32) -> Bool;
    fn GetLocaleInfoW(lcid: u32, kind: u32, buf: *mut u16, n: i32) -> i32;
    fn GetLocaleInfoA(lcid: u32, kind: u32, buf: *mut u8, n: i32) -> i32;
    fn LCMapStringW(lcid: u32, flags: u32, src: *const u16, n: i32, dst: *mut u16, m: i32) -> i32;
    fn LCMapStringA(lcid: u32, flags: u32, src: *const u8, n: i32, dst: *mut u8, m: i32) -> i32;
    fn CompareStringW(lcid: u32, flags: u32, a: *const u16, n: i32, b: *const u16, m: i32) -> i32;
    fn lstrlenW(s: *const u16) -> i32;
    fn lstrlenA(s: *const u8) -> i32;
    fn lstrcmpW(a: *const u16, b: *const u16) -> i32;
    fn lstrcmpiW(a: *const u16, b: *const u16) -> i32;
    fn lstrcmpA(a: *const u8, b: *const u8) -> i32;
    fn lstrcmpiA(a: *const u8, b: *const u8) -> i32;
    fn GetStringTypeW(kind: u32, s: *const u16, n: i32, out: *mut u16) -> Bool;
    fn IsDBCSLeadByte(b: u8) -> Bool;
    fn GetDateFormatW(
        lcid: u32,
        flags: u32,
        st: *const SystemTime,
        format: *const u16,
        buf: *mut u16,
        n: i32,
    ) -> i32;
    fn GetTimeFormatW(
        lcid: u32,
        flags: u32,
        st: *const SystemTime,
        format: *const u16,
        buf: *mut u16,
        n: i32,
    ) -> i32;
    fn GetSystemTime(st: *mut SystemTime);
    fn GetLocalTime(st: *mut SystemTime);
    fn GetDynamicTimeZoneInformation(info: *mut u8) -> u32;
    fn FileTimeToLocalFileTime(utc: *const u64, local: *mut u64) -> i32;
    fn LocalFileTimeToFileTime(local: *const u64, utc: *mut u64) -> i32;
    fn CompareFileTime(a: *const u64, b: *const u64) -> i32;
    fn SystemTimeToTzSpecificLocalTime(
        tz: *const u8,
        utc: *const SystemTime,
        local: *mut SystemTime,
    ) -> Bool;
    fn TzSpecificLocalTimeToSystemTime(
        tz: *const u8,
        local: *const SystemTime,
        utc: *mut SystemTime,
    ) -> Bool;
    fn GetUserGeoID(class: u32) -> i32;
    fn LCIDToLocaleName(lcid: u32, buf: *mut u16, n: i32, flags: u32) -> i32;
    fn GetSystemDefaultUILanguage() -> u16;
    fn LocaleNameToLCID(name: *const u16, flags: u32) -> u32;
    fn IsValidLocaleName(name: *const u16) -> Bool;
    fn EnumSystemLocalesEx(
        f: LocaleEnumProcEx,
        flags: u32,
        param: isize,
        reserved: *mut c_void,
    ) -> Bool;
    fn GetCurrentPackageId(len: *mut u32, buf: *mut u8) -> i32;
    fn GetGeoInfoA(geo: i32, kind: u32, buf: *mut u8, n: i32, lang: u16) -> i32;
}

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

/// SYSTEMTIME: year, month, day of week, day, hour, minute, second, ms.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct SystemTime([u16; 8]);

const LOCALE_SDECIMAL: u32 = 0x0e;
const LOCALE_STHOUSAND: u32 = 0x0f;
const LOCALE_IDEFAULTCODEPAGE: u32 = 0x0b;
const LOCALE_SISO639LANGNAME: u32 = 0x59;
const LOCALE_SISO3166CTRYNAME: u32 = 0x5a;
const LOCALE_RETURN_NUMBER: u32 = 0x2000_0000;
const LOCALE_USER_DEFAULT: u32 = 0x400;
const LCID_INSTALLED: u32 = 1;
const LCID_SUPPORTED: u32 = 2;
const LCMAP_LOWERCASE: u32 = 0x100;
const LCMAP_UPPERCASE: u32 = 0x200;
const NORM_IGNORECASE: u32 = 1;
const CSTR_LESS_THAN: i32 = 1;
const CSTR_EQUAL: i32 = 2;
const CSTR_GREATER_THAN: i32 = 3;
const CT_CTYPE1: u32 = 1;
const CT_CTYPE2: u32 = 2;
const CT_CTYPE3: u32 = 4;
const DATE_SHORTDATE: u32 = 1;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const GEOCLASS_NATION: u32 = 16;
const GEO_ISO2: u32 = 4;

fn out(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid buffer and output pointer.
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

fn hex(v: u32) -> [u8; 8] {
    let mut s = [0u8; 8];
    for (i, c) in s.iter_mut().enumerate() {
        let d = (v >> (28 - 4 * i)) & 0xf;
        *c = if d < 10 { b'0' + d as u8 } else { b'a' + d as u8 - 10 };
    }
    s
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        out(b"kernel32_locale_test: check ");
        out(&hex(self.0));
        out(b" got ");
        out(&hex(got as u32));
        check_line(core::panic::Location::caller().line());
        out(b"\r\n");
        Err(self.0)
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    /// `got` holds `want` followed by a NUL.
    #[track_caller]
    fn text(&mut self, got: &[u16], want: &str) -> Result<(), u32> {
        let n = want.len();
        let same = got.len() > n
            && got[..n].iter().zip(want.bytes()).all(|(&a, b)| a == u16::from(b))
            && got[n] == 0;
        self.ok(same, u64::from(got.first().copied().unwrap_or(0)))
    }
}

/// A NUL-terminated UTF-16 copy of an ASCII string.
fn w(s: &str) -> [u16; 32] {
    let mut b = [0u16; 32];
    for (d, c) in b.iter_mut().zip(s.bytes()) {
        *d = c.into();
    }
    b
}

static SAW_409: AtomicU32 = AtomicU32::new(0);
static SAW_EN_US: AtomicU32 = AtomicU32::new(0);

extern "system" fn on_locale_ex(name: *const u16, _flags: u32, param: isize) -> Bool {
    let want = w("en-US");
    // SAFETY: a NUL-terminated locale name.
    let same = (0..6).all(|i| unsafe { *name.add(i) } == want[i]);
    if same && param == 77 {
        SAW_EN_US.fetch_add(1, Ordering::SeqCst);
    }
    1
}

extern "system" fn on_locale(name: *const u16) -> Bool {
    let want = w("00000409");
    // SAFETY: a NUL-terminated locale id string.
    let same = (0..9).all(|i| unsafe { *name.add(i) } == want[i]);
    if same {
        SAW_409.fetch_add(1, Ordering::SeqCst);
    }
    1
}

/// Whether this runs on gala: no ntdll is loaded, or the loaded one is
/// gala's (it exports GalaConsoleCreate), as `ntrt::on_gala` decides.
fn on_gala() -> bool {
    // SAFETY: NUL-terminated names.
    unsafe {
        let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
        ntdll.is_null() || !GetProcAddress(ntdll, c"GalaConsoleCreate".as_ptr().cast()).is_null()
    }
}

fn locales(c: &mut Checks) -> Result<(), u32> {
    // SAFETY: plain kernel32 calls with buffers of ours.
    unsafe {
        c.eq(GetUserDefaultLCID().into(), 0x409)?;
        // The system locale ("language for non-Unicode programs") is the
        // machine's (25H2 measured 0x401, ar-SA, with an en-US user):
        // installed, and the same as its name's; gala's is en-US.
        let system = GetSystemDefaultLCID();
        c.ok(IsValidLocale(system, LCID_INSTALLED) != 0, system.into())?;
        let mut name = [0u16; 85];
        c.ok(GetSystemDefaultLocaleName(name.as_mut_ptr(), 85) > 1, GetLastError().into())?;
        c.eq(LocaleNameToLCID(name.as_ptr(), 0).into(), system.into())?;
        if on_gala() {
            c.eq(system.into(), 0x409)?;
        }
        c.eq(GetUserDefaultUILanguage().into(), 0x409)?;
        c.ok(IsValidLocale(0x409, LCID_SUPPORTED) != 0, 0)?;
        c.eq(IsValidLocale(0x0012_3456, LCID_SUPPORTED) as u64, 0)?;
        c.ok(EnumSystemLocalesW(on_locale, LCID_SUPPORTED) != 0, GetLastError().into())?;
        c.eq(SAW_409.load(Ordering::SeqCst).into(), 1)?;
        // Locale names (the Vista API the C runtime prefers).
        let mut name = [0u16; 16];
        c.eq(LCIDToLocaleName(0x409, name.as_mut_ptr(), 16, 0) as u64, 6)?;
        c.ok(name[..6] == w("en-US")[..6], name[0].into())?;
        c.eq(LocaleNameToLCID(w("en-US").as_ptr(), 0).into(), 0x409)?;
        c.ok(IsValidLocaleName(w("en-US").as_ptr()) != 0, 0)?;
        // A well-formed tag of a language Windows does not know names a
        // custom locale: valid on 24H2 (the windows CI job measured 1).
        c.eq(IsValidLocaleName(w("xx-QQ").as_ptr()) as u64, 1)?;
        c.ok(
            EnumSystemLocalesEx(on_locale_ex, 0, 77, core::ptr::null_mut()) != 0,
            GetLastError().into(),
        )?;
        c.eq(SAW_EN_US.load(Ordering::SeqCst).into(), 1)?;
        // Not a packaged (Store) app: APPMODEL_ERROR_NO_PACKAGE.
        let mut len = 0u32;
        c.eq(GetCurrentPackageId(&mut len, core::ptr::null_mut()) as u64, 15700)?;

        let mut buf = [0u16; 16];
        c.eq(GetLocaleInfoW(0x409, LOCALE_SDECIMAL, buf.as_mut_ptr(), 16) as u64, 2)?;
        c.text(&buf, ".")?;
        c.eq(GetLocaleInfoW(0x409, LOCALE_STHOUSAND, buf.as_mut_ptr(), 16) as u64, 2)?;
        c.text(&buf, ",")?;
        c.eq(
            GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SISO639LANGNAME, buf.as_mut_ptr(), 16)
                as u64,
            3,
        )?;
        c.text(&buf, "en")?;
        c.eq(GetLocaleInfoW(0x409, LOCALE_SISO3166CTRYNAME, buf.as_mut_ptr(), 16) as u64, 3)?;
        c.text(&buf, "US")?;
        c.eq(GetLocaleInfoW(0x409, LOCALE_IDEFAULTCODEPAGE, buf.as_mut_ptr(), 16) as u64, 4)?;
        c.text(&buf, "437")?;
        // What Delphi's run-time library reads as it starts (the LCTYPE
        // values are winnls.h's): the short time, the AM/PM position, the
        // calendar, the first day of the week and of the year.
        for (kind, text) in [
            (0x79, "h:mm tt"),     // LOCALE_SSHORTTIME
            (0x1005, "0"),         // LOCALE_ITIMEMARKPOSN
            (0x1006, "MMMM yyyy"), // LOCALE_SYEARMONTH
            (0x1009, "1"),         // LOCALE_ICALENDARTYPE
            (0x100c, "6"),         // LOCALE_IFIRSTDAYOFWEEK
            (0x100d, "0"),         // LOCALE_IFIRSTWEEKOFYEAR
            (0x1012, "037"),       // LOCALE_IDEFAULTEBCDICCODEPAGE
            (0x70, "0"),           // LOCALE_IREADINGLAYOUT: left to right
        ] {
            buf = [0xffff; 16];
            let n = GetLocaleInfoW(0x409, kind, buf.as_mut_ptr(), 16) as usize;
            let same = n == text.len() + 1
                && buf[..text.len()].iter().zip(text.bytes()).all(|(&a, b)| a == u16::from(b))
                && buf[text.len()] == 0;
            c.ok(same, kind.into())?; // the failing LCTYPE
        }
        // A size query, then a buffer too small.
        c.eq(GetLocaleInfoW(0x409, LOCALE_SISO639LANGNAME, core::ptr::null_mut(), 0) as u64, 3)?;
        SetLastError(0);
        c.eq(GetLocaleInfoW(0x409, LOCALE_SISO639LANGNAME, buf.as_mut_ptr(), 2) as u64, 0)?;
        c.eq(GetLastError().into(), ERROR_INSUFFICIENT_BUFFER.into())?;
        // A number: a DWORD in the buffer, the count in WCHARs (2).
        let mut number = 0u32;
        c.eq(
            GetLocaleInfoW(
                0x409,
                LOCALE_IDEFAULTCODEPAGE | LOCALE_RETURN_NUMBER,
                (&mut number as *mut u32).cast(),
                2,
            ) as u64,
            2,
        )?;
        c.eq(number.into(), 437)?;
        let mut abuf = [0u8; 16];
        c.eq(GetLocaleInfoA(0x409, LOCALE_SISO3166CTRYNAME, abuf.as_mut_ptr(), 16) as u64, 3)?;
        c.ok(&abuf[..3] == b"US\0", abuf[0].into())?;
    }
    Ok(())
}

fn strings(c: &mut Checks) -> Result<(), u32> {
    // SAFETY: plain kernel32 calls with buffers of ours.
    unsafe {
        let mut buf = [0u16; 16];
        let abc = w("abc");
        c.eq(
            LCMapStringW(0x409, LCMAP_UPPERCASE, abc.as_ptr(), -1, buf.as_mut_ptr(), 16) as u64,
            4,
        )?;
        c.text(&buf, "ABC")?;
        let mixed = w("AbC");
        buf = [0xffff; 16];
        c.eq(
            LCMapStringW(0x409, LCMAP_LOWERCASE, mixed.as_ptr(), 3, buf.as_mut_ptr(), 16) as u64,
            3,
        )?;
        c.ok(buf[..3] == abc[..3] && buf[3] == 0xffff, buf[0].into())?; // no NUL added
        c.eq(
            LCMapStringW(0x409, LCMAP_UPPERCASE, abc.as_ptr(), -1, core::ptr::null_mut(), 0) as u64,
            4,
        )?;

        // LCMapStringA: the same in the ANSI code page; a size query counts
        // the NUL of a -1 length.
        let mut out = [0u8; 16];
        let abc = c"abc".as_ptr().cast::<u8>();
        c.eq(LCMapStringA(0x409, LCMAP_UPPERCASE, abc, -1, out.as_mut_ptr(), 16) as u64, 4)?;
        c.ok(&out[..4] == b"ABC\0", out[0].into())?;
        c.eq(LCMapStringA(0x409, LCMAP_UPPERCASE, abc, -1, core::ptr::null_mut(), 0) as u64, 4)?;
        c.eq(
            LCMapStringA(0x409, 0x100, c"MiX".as_ptr().cast(), 2, out.as_mut_ptr(), 16) as u64,
            2,
        )?;
        c.ok(&out[..2] == b"mi", out[0].into())?;

        let cmp = |a: &str, b: &str, flags: u32| {
            let (a, b) = (w(a), w(b));
            CompareStringW(0x409, flags, a.as_ptr(), -1, b.as_ptr(), -1)
        };
        c.eq(cmp("abc", "abd", 0) as u64, CSTR_LESS_THAN as u64)?;
        c.eq(cmp("abc", "abc", 0) as u64, CSTR_EQUAL as u64)?;
        c.eq(cmp("b", "a", 0) as u64, CSTR_GREATER_THAN as u64)?;
        c.eq(cmp("a", "B", 0) as u64, CSTR_LESS_THAN as u64)?; // not ordinal
        c.eq(cmp("a", "A", 0) as u64, CSTR_LESS_THAN as u64)?; // lower case first
        c.eq(cmp("ABC", "abc", NORM_IGNORECASE) as u64, CSTR_EQUAL as u64)?;
        c.eq(cmp("ab", "abc", 0) as u64, CSTR_LESS_THAN as u64)?;
        // lstrcmp(i)W: the same order, as negative, zero or positive.
        let lcmp = |a: &str, b: &str| lstrcmpW(w(a).as_ptr(), w(b).as_ptr());
        let lcmpi = |a: &str, b: &str| lstrcmpiW(w(a).as_ptr(), w(b).as_ptr());
        c.ok(lcmp("a", "B") < 0, 0)?;
        c.ok(lcmp("a", "A") < 0, 0)?;
        c.eq(lcmp("abc", "abc") as u64, 0)?;
        c.ok(lcmp("b", "a") > 0, 0)?;
        c.eq(lcmpi("abc", "ABC") as u64, 0)?;
        c.ok(lcmpi("b", "A") > 0, 0)?;
        c.eq(lstrlenW(w("abc").as_ptr()) as u64, 3)?;
        c.eq(lstrlenW(core::ptr::null()) as u64, 0)?;
        c.eq(lstrlenA(c"abcd".as_ptr().cast()) as u64, 4)?;
        c.ok(lstrcmpA(c"a".as_ptr().cast(), c"B".as_ptr().cast()) < 0, 0)?;
        c.eq(lstrcmpA(c"sqlboot".as_ptr().cast(), c"sqlboot".as_ptr().cast()) as u64, 0)?;
        c.eq(lstrcmpiA(c"SQLBOOT.DLL".as_ptr().cast(), c"sqlboot.dll".as_ptr().cast()) as u64, 0)?;

        let s = w("a1 A,");
        let mut types = [0u16; 5];
        c.ok(GetStringTypeW(CT_CTYPE1, s.as_ptr(), 5, types.as_mut_ptr()) != 0, 0)?;
        c.eq(types[0].into(), 0x382)?; // lower, xdigit, alpha, defined
        c.eq(types[1].into(), 0x284)?; // digit, xdigit, defined
        c.eq(types[2].into(), 0x248)?; // space, blank, defined
        c.eq(types[3].into(), 0x381)?; // upper, xdigit, alpha, defined
        c.eq(types[4].into(), 0x210)?; // punct, defined
        c.eq(IsDBCSLeadByte(b'A') as u64, 0)?;
    }
    Ok(())
}

fn times(c: &mut Checks) -> Result<(), u32> {
    // SAFETY: plain kernel32 calls with buffers of ours.
    unsafe {
        // 2024-10-15 (a Tuesday) 13:05:09.
        let st = SystemTime([2024, 10, 2, 15, 13, 5, 9, 0]);
        let mut buf = [0u16; 32];
        let picture = w("yyyy-MM-dd");
        c.eq(GetDateFormatW(0x409, 0, &st, picture.as_ptr(), buf.as_mut_ptr(), 32) as u64, 11)?;
        c.text(&buf, "2024-10-15")?;
        c.eq(
            GetDateFormatW(0x409, DATE_SHORTDATE, &st, core::ptr::null(), buf.as_mut_ptr(), 32)
                as u64,
            11,
        )?;
        c.text(&buf, "10/15/2024")?;
        let picture = w("d MMM yy");
        c.eq(GetDateFormatW(0x409, 0, &st, picture.as_ptr(), buf.as_mut_ptr(), 32) as u64, 10)?;
        c.text(&buf, "15 Oct 24")?;
        let picture = w("HH':'mm':'ss");
        c.eq(GetTimeFormatW(0x409, 0, &st, picture.as_ptr(), buf.as_mut_ptr(), 32) as u64, 9)?;
        c.text(&buf, "13:05:09")?;
        let picture = w("h:mm tt");
        c.eq(GetTimeFormatW(0x409, 0, &st, picture.as_ptr(), buf.as_mut_ptr(), 32) as u64, 8)?;
        c.text(&buf, "1:05 PM")?;

        // The time zone is UTC: local time is system time.
        let (mut utc, mut local) = (SystemTime::default(), SystemTime::default());
        GetSystemTime(&mut utc);
        GetLocalTime(&mut local);
        c.ok(utc.0[..5] == local.0[..5], local.0[4].into())?; // to the hour
        let mut info = [0u8; 432];
        c.eq(GetDynamicTimeZoneInformation(info.as_mut_ptr()).into(), 0)?; // UNKNOWN
        c.eq(u32::from_le_bytes(info[..4].try_into().unwrap()).into(), 0)?; // Bias
        let key = &info[172..172 + 8];
        c.ok(key == [b'U', 0, b'T', 0, b'C', 0, 0, 0], key[0].into())?; // TimeZoneKeyName
        let mut back = SystemTime::default();
        c.ok(SystemTimeToTzSpecificLocalTime(core::ptr::null(), &st, &mut local) != 0, 0)?;
        // FILETIMEs in the UTC time zone: local is UTC, both ways;
        // CompareFileTime orders them.
        let (t, mut l, mut utc) = (0x01d9_0000_1234_5678u64, 0u64, 0u64);
        c.ok(FileTimeToLocalFileTime(&t, &mut l) != 0, 0)?;
        c.eq(l, t)?;
        c.ok(LocalFileTimeToFileTime(&l, &mut utc) != 0, 0)?;
        c.eq(utc, t)?;
        let later = t + 1;
        c.eq(CompareFileTime(&t, &later) as u64, u64::MAX)?; // -1
        c.eq(CompareFileTime(&later, &t) as u64, 1)?;
        c.eq(CompareFileTime(&t, &t) as u64, 0)?;
        c.ok(local == st, local.0[4].into())?;
        c.ok(TzSpecificLocalTimeToSystemTime(core::ptr::null(), &local, &mut back) != 0, 0)?;
        c.ok(back == st, back.0[4].into())?;

        c.eq(GetUserGeoID(GEOCLASS_NATION) as u64, 244)?;
        let mut abuf = [0u8; 8];
        c.eq(GetGeoInfoA(244, GEO_ISO2, abuf.as_mut_ptr(), 8, 0) as u64, 3)?;
        c.ok(&abuf[..3] == b"US\0", abuf[0].into())?;
    }
    Ok(())
}

/// The preferred UI languages: one, en-US, as a double-NUL-terminated
/// list of names (MUI_LANGUAGE_NAME) or hexadecimal ids (MUI_LANGUAGE_ID);
/// the system's list starts with its default UI language.
fn ui_languages(c: &mut Checks) -> Result<(), u32> {
    // SAFETY: plain calls with buffers of ours.
    unsafe {
        let (mut count, mut len) = (0u32, 0u32);
        let ok = GetUserPreferredUILanguages(0x8, &mut count, core::ptr::null_mut(), &mut len);
        c.ok(ok != 0 && count == 1 && len == 7, len.into())?;
        let mut buf = [0xffffu16; 16];
        let mut len = 16u32;
        c.ok(GetUserPreferredUILanguages(0x8, &mut count, buf.as_mut_ptr(), &mut len) != 0, 0)?;
        c.eq(len.into(), 7)?;
        c.text(&buf, "en-US")?;
        c.eq(buf[6].into(), 0)?;
        let mut len = 16u32;
        c.ok(GetUserPreferredUILanguages(0x4, &mut count, buf.as_mut_ptr(), &mut len) != 0, 0)?;
        c.eq(len.into(), 6)?;
        c.text(&buf, "0409")?;
        let mut len = 3u32;
        c.eq(GetUserPreferredUILanguages(0x8, &mut count, buf.as_mut_ptr(), &mut len) as u64, 0)?;
        c.eq(GetLastError().into(), 122)?; // ERROR_INSUFFICIENT_BUFFER
        let mut len = 16u32;
        c.ok(GetSystemPreferredUILanguages(0x8, &mut count, buf.as_mut_ptr(), &mut len) != 0, 0)?;
        // The system's first preferred UI language is its default UI
        // language (machine-dependent: not en-US on every Windows; en-US
        // under gala).
        let mut system = [0u16; 86];
        let n = LCIDToLocaleName(GetSystemDefaultUILanguage().into(), system.as_mut_ptr(), 86, 0);
        c.ok(n > 1, n as u64)?;
        let n = n as usize; // with its NUL
        c.ok(buf.len() >= n && buf[..n] == system[..n], buf[0].into())?;
    }
    Ok(())
}

/// GetCPInfoExW of CP_ACP: the ANSI code page itself, its "?" default
/// character, U+003F as the Unicode default (U+FFFD when the ANSI code
/// page is UTF-8, which is its own answer), a name starting with its
/// number. (CPINFOEXW: MaxCharSize, DefaultChar[2], LeadByte[12],
/// UnicodeDefaultChar, CodePage, CodePageName[260].)
fn code_page_info(c: &mut Checks) -> Result<(), u32> {
    let mut info = [0u8; 24 + 520];
    // SAFETY: a CPINFOEXW-sized buffer.
    unsafe {
        c.ok(GetCPInfoExW(0, 0, info.as_mut_ptr()) != 0, GetLastError().into())?;
        let acp = GetACP();
        let at = |o: usize| u32::from_le_bytes(info[o..o + 4].try_into().unwrap_or([0; 4]));
        c.eq(at(20).into(), acp.into())?;
        c.ok(at(0) >= 1, at(0).into())?;
        c.eq(info[4].into(), u64::from(b'?'))?;
        let unicode_default = if acp == 65001 { 0xfffd } else { 0x3f };
        c.eq(u16::from_le_bytes([info[18], info[19]]).into(), unicode_default)?;
        // The name begins with the number ("65001 (UTF-8)", "1252  (ANSI - Latin I)").
        let mut digits = [0u16; 10];
        let mut n = acp;
        let mut k = 10;
        while n > 0 {
            k -= 1;
            digits[k] = u16::from(b'0') + (n % 10) as u16;
            n /= 10;
        }
        let name: &[u16] = core::slice::from_raw_parts(info.as_ptr().add(24).cast(), 10 - k);
        c.ok(name == &digits[k..], name[0].into())?;
    }
    Ok(())
}

const MB_COMPOSITE: u32 = 2;
const MB_ERR_INVALID_CHARS: u32 = 8;
const WC_ERR_INVALID_CHARS: u32 = 0x80;
const WC_COMPOSITECHECK: u32 = 0x200;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INVALID_FLAGS: u32 = 1004;
const ERROR_NO_UNICODE_TRANSLATION: u32 = 1113;

/// GetCPInfo, GetCPInfoExW, IsValidCodePage and the two converters in the
/// code page they are given, with real Windows' answers. Every page is
/// named here, so none of this depends on the machine's own ANSI code
/// page (which differs between this test's two hosts).
fn code_pages(c: &mut Checks) -> Result<(), u32> {
    // SAFETY: plain kernel32 calls with buffers of ours.
    unsafe {
        // CPINFO (MaxCharSize, DefaultChar[2], LeadByte[12]) of the page
        // asked about: one byte a character for a single-byte page, four
        // for UTF-8, '?' and no lead bytes for both.
        let mut info = [0xffu8; 20];
        for (cp, max) in [(1252u32, 1u64), (437, 1), (20127, 1), (28591, 1), (65001, 4)] {
            info = [0xff; 20];
            c.ok(GetCPInfo(cp, info.as_mut_ptr()) != 0, cp.into())?;
            let size = u32::from_le_bytes(info[..4].try_into().unwrap_or([0; 4]));
            c.eq(size.into(), max)?;
            c.eq(info[4].into(), u64::from(b'?'))?;
            c.ok(info[6..18].iter().all(|&b| b == 0), cp.into())?;
        }
        // UTF-16 is not a code page a conversion can use, and an unknown
        // number is not one either: ERROR_INVALID_PARAMETER for both.
        for cp in [1200u32, 1201, 99999] {
            SetLastError(0);
            c.eq(GetCPInfo(cp, info.as_mut_ptr()) as u64, 0)?;
            c.eq(GetLastError().into(), ERROR_INVALID_PARAMETER.into())?;
        }
        // GetCPInfoExW of a named page: its own number, its name, and
        // U+003F as the Unicode default against UTF-8's U+FFFD.
        let mut ex;
        for (cp, name, udef) in [
            (1252u32, "1252  (ANSI - Latin I)", 0x3fu64),
            (437, "437   (OEM - United States)", 0x3f),
            (65001, "65001 (UTF-8)", 0xfffd),
        ] {
            ex = [0; 24 + 520];
            c.ok(GetCPInfoExW(cp, 0, ex.as_mut_ptr()) != 0, cp.into())?;
            c.eq(u32::from_le_bytes(ex[20..24].try_into().unwrap_or([0; 4])).into(), cp.into())?;
            c.eq(u16::from_le_bytes([ex[18], ex[19]]).into(), udef)?;
            let text: &[u16] = core::slice::from_raw_parts(ex.as_ptr().add(24).cast(), name.len());
            c.ok(text.iter().zip(name.bytes()).all(|(&a, b)| a == u16::from(b)), cp.into())?;
        }
        // IsValidCodePage says yes to exactly the pages the converters
        // serve; CP_ACP, CP_OEMCP, CP_MACCP and CP_THREAD_ACP are not
        // code page numbers and are refused, as are UTF-16's.
        for cp in [
            65001u32, 1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258, 437, 850, 852, 866,
            874, 20127, 28591, 28592, 28605,
        ] {
            c.ok(IsValidCodePage(cp) != 0, cp.into())?;
        }
        for cp in [0u32, 1, 2, 3, 1200, 1201, 12000, 12001, 99999] {
            c.eq(IsValidCodePage(cp) as u64, 0)?;
        }
        // No single-byte page has lead bytes.
        c.eq(IsDBCSLeadByteEx(1252, 0x81) as u64, 0)?;
        c.eq(IsDBCSLeadByteEx(65001, 0xc3) as u64, 0)?;
        c.eq(IsDBCSLeadByte(0x81) as u64, 0)?;

        // Widening in the page given. 1252's 0x80 is the euro sign and
        // its 0xff is U+00FF; 437's 0x80 is C-cedilla; 20127 masks the
        // high bit (0x80 is U+0000, 0xff U+007F).
        let mut w = [0xbeefu16; 8];
        c.eq(MultiByteToWideChar(1252, 0, b"\x80\xff".as_ptr(), 2, w.as_mut_ptr(), 8) as u64, 2)?;
        c.eq(w[0].into(), 0x20ac)?;
        c.eq(w[1].into(), 0xff)?;
        c.eq(w[2].into(), 0xbeef)?; // the unit past the run is untouched
        c.eq(MultiByteToWideChar(437, 0, b"\x80".as_ptr(), 1, w.as_mut_ptr(), 8) as u64, 1)?;
        c.eq(w[0].into(), 0xc7)?;
        c.eq(MultiByteToWideChar(20127, 0, b"\x80\xff".as_ptr(), 2, w.as_mut_ptr(), 8) as u64, 2)?;
        c.eq(w[0].into(), 0)?;
        c.eq(w[1].into(), 0x7f)?;
        // Every byte of a single-byte page is a character, and the
        // narrowing gives the byte back.
        for b in 0..=255u8 {
            let n = MultiByteToWideChar(1252, 0, [b].as_ptr(), 1, w.as_mut_ptr(), 8);
            c.eq(n as u64, 1)?;
            let mut back = [0u8; 4];
            let m = WideCharToMultiByte(
                1252,
                0,
                w.as_ptr(),
                1,
                back.as_mut_ptr(),
                4,
                core::ptr::null(),
                core::ptr::null_mut(),
            );
            c.eq(m as u64, 1)?;
            c.eq(back[0].into(), b.into())?;
        }
        // UTF-8: a byte that is not UTF-8 costs one U+FFFD and the rest
        // of the string still converts; a negative count writes the NUL.
        w = [0xbeef; 8];
        c.eq(
            MultiByteToWideChar(65001, 0, c"a\xffb".as_ptr().cast(), -1, w.as_mut_ptr(), 8) as u64,
            4,
        )?;
        c.eq(w[0].into(), u64::from(b'a'))?;
        c.eq(w[1].into(), 0xfffd)?;
        c.eq(w[2].into(), u64::from(b'b'))?;
        c.eq(w[3].into(), 0)?;
        c.eq(w[4].into(), 0xbeef)?;
        // MB_ERR_INVALID_CHARS refuses it instead.
        SetLastError(0);
        c.eq(
            MultiByteToWideChar(
                65001,
                MB_ERR_INVALID_CHARS,
                b"a\xffb".as_ptr(),
                3,
                w.as_mut_ptr(),
                8,
            ) as u64,
            0,
        )?;
        c.eq(GetLastError().into(), ERROR_NO_UNICODE_TRANSLATION.into())?;
        // How many U+FFFD an ill-formed sequence costs, measured: the
        // lead byte takes the continuation bytes after it that its own
        // second-byte range allows, and the byte that ended the sequence
        // early is consumed rather than read again -- so `e0 80 80` is
        // two and not the three Unicode's recommendation would give.
        for (bytes, want) in [
            (b"\xe0\x80\x80".as_slice(), "..".as_bytes()),
            (b"\xe0\x80A", b".A"),
            (b"\xe0\xa0A", b".A"),
            (b"\xed\xa0\x80", b".."),
            (b"\xc0\x80", b".."),
            (b"\xc2A", b".A"),
            (b"\xf4\x90\x80\x80", b"..."),
            (b"\xf5\x80\x80\x80", b"...."),
            (b"\x80\x80", b".."),
            (b"\xe0\xa0", b"."),
            (b"\xf0\x90\x80", b"."),
        ] {
            w = [0xbeef; 8];
            let n = MultiByteToWideChar(
                65001,
                0,
                bytes.as_ptr(),
                bytes.len() as i32,
                w.as_mut_ptr(),
                8,
            );
            // The first byte of the input, so a report names the case.
            c.ok(n as usize == want.len(), (u64::from(bytes[0]) << 16) | n as u64)?;
            for (i, &k) in want.iter().enumerate() {
                let expect = if k == b'.' { 0xfffd } else { u64::from(k) };
                c.ok(u64::from(w[i]) == expect, (u64::from(bytes[0]) << 16) | u64::from(w[i]))?;
            }
            // And MB_ERR_INVALID_CHARS refuses every one of them.
            SetLastError(0);
            let n = MultiByteToWideChar(
                65001,
                MB_ERR_INVALID_CHARS,
                bytes.as_ptr(),
                bytes.len() as i32,
                w.as_mut_ptr(),
                8,
            );
            c.eq(n as u64, 0)?;
            c.eq(GetLastError().into(), ERROR_NO_UNICODE_TRANSLATION.into())?;
        }
        // A well-formed four-byte sequence is a surrogate pair.
        w = [0xbeef; 8];
        c.eq(
            MultiByteToWideChar(65001, 0, b"\xf0\x90\x80\x80".as_ptr(), 4, w.as_mut_ptr(), 8)
                as u64,
            2,
        )?;
        c.eq(w[0].into(), 0xd800)?;
        c.eq(w[1].into(), 0xdc00)?;
        // A zero destination size is a size query; one too small keeps
        // what fitted and answers 0 with ERROR_INSUFFICIENT_BUFFER.
        c.eq(
            MultiByteToWideChar(1252, 0, b"abcd".as_ptr(), 4, core::ptr::null_mut(), 0) as u64,
            4,
        )?;
        w = [0xbeef; 8];
        SetLastError(0);
        c.eq(MultiByteToWideChar(1252, 0, b"abcd".as_ptr(), 4, w.as_mut_ptr(), 2) as u64, 0)?;
        c.eq(GetLastError().into(), ERROR_INSUFFICIENT_BUFFER.into())?;
        c.eq(w[0].into(), u64::from(b'a'))?;
        c.eq(w[1].into(), u64::from(b'b'))?;
        c.eq(w[2].into(), 0xbeef)?;
        // A zero source length is ERROR_INVALID_PARAMETER, as is a
        // negative destination size.
        SetLastError(0);
        c.eq(MultiByteToWideChar(1252, 0, b"ab".as_ptr(), 0, w.as_mut_ptr(), 8) as u64, 0)?;
        c.eq(GetLastError().into(), ERROR_INVALID_PARAMETER.into())?;
        SetLastError(0);
        c.eq(MultiByteToWideChar(1252, 0, b"ab".as_ptr(), 2, w.as_mut_ptr(), -1) as u64, 0)?;
        c.eq(GetLastError().into(), ERROR_INVALID_PARAMETER.into())?;
        // MB_COMPOSITE asks for the decomposition: 1252's 0xe9 is
        // U+0065 U+0301. MB_PRECOMPOSED and MB_COMPOSITE together are
        // ERROR_INVALID_FLAGS for a single-byte page and ignored by
        // UTF-8, and a flag neither takes is ERROR_INVALID_FLAGS.
        c.eq(
            MultiByteToWideChar(1252, MB_COMPOSITE, b"\xe9".as_ptr(), 1, w.as_mut_ptr(), 8) as u64,
            2,
        )?;
        c.eq(w[0].into(), 0x65)?;
        c.eq(w[1].into(), 0x301)?;
        SetLastError(0);
        c.eq(MultiByteToWideChar(1252, 3, b"ab".as_ptr(), 2, w.as_mut_ptr(), 8) as u64, 0)?;
        c.eq(GetLastError().into(), ERROR_INVALID_FLAGS.into())?;
        c.eq(MultiByteToWideChar(65001, 3, b"ab".as_ptr(), 2, w.as_mut_ptr(), 8) as u64, 2)?;
        SetLastError(0);
        c.eq(MultiByteToWideChar(1252, 0x10, b"ab".as_ptr(), 2, w.as_mut_ptr(), 8) as u64, 0)?;
        c.eq(GetLastError().into(), ERROR_INVALID_FLAGS.into())?;

        // Narrowing: a character the page holds is its byte, one it does
        // not is the default character with lpUsedDefaultChar set, and
        // lpDefaultChar replaces it.
        let mut b = [0u8; 8];
        let mut used: Bool = 7;
        let e9 = [0xe9u16];
        c.eq(
            WideCharToMultiByte(
                1252,
                0,
                e9.as_ptr(),
                1,
                b.as_mut_ptr(),
                8,
                core::ptr::null(),
                &mut used,
            ) as u64,
            1,
        )?;
        c.eq(b[0].into(), 0xe9)?;
        c.eq(used as u64, 0)?;
        let han = [0x4e00u16];
        c.eq(
            WideCharToMultiByte(
                1252,
                0,
                han.as_ptr(),
                1,
                b.as_mut_ptr(),
                8,
                core::ptr::null(),
                &mut used,
            ) as u64,
            1,
        )?;
        c.eq(b[0].into(), u64::from(b'?'))?;
        c.eq(used as u64, 1)?;
        c.eq(
            WideCharToMultiByte(
                1252,
                0,
                han.as_ptr(),
                1,
                b.as_mut_ptr(),
                8,
                b"X".as_ptr(),
                &mut used,
            ) as u64,
            1,
        )?;
        c.eq(b[0].into(), u64::from(b'X'))?;
        c.eq(used as u64, 1)?;
        // 437's C-cedilla is 0x80 again, the other way round.
        let c7 = [0xc7u16];
        c.eq(
            WideCharToMultiByte(
                437,
                0,
                c7.as_ptr(),
                1,
                b.as_mut_ptr(),
                8,
                core::ptr::null(),
                core::ptr::null_mut(),
            ) as u64,
            1,
        )?;
        c.eq(b[0].into(), 0x80)?;
        // WC_COMPOSITECHECK composes a starter and the mark after it:
        // "A" and U+0301 are 1252's 0xc1.
        let a_acute = [0x41u16, 0x301];
        c.eq(
            WideCharToMultiByte(
                1252,
                WC_COMPOSITECHECK,
                a_acute.as_ptr(),
                2,
                b.as_mut_ptr(),
                8,
                core::ptr::null(),
                &mut used,
            ) as u64,
            1,
        )?;
        c.eq(b[0].into(), 0xc1)?;
        // WC_ERR_INVALID_CHARS is UTF-8's alone: a single-byte page
        // refuses it, and UTF-8 refuses an unpaired surrogate with it.
        SetLastError(0);
        c.eq(
            WideCharToMultiByte(
                1252,
                WC_ERR_INVALID_CHARS,
                e9.as_ptr(),
                1,
                b.as_mut_ptr(),
                8,
                core::ptr::null(),
                core::ptr::null_mut(),
            ) as u64,
            0,
        )?;
        c.eq(GetLastError().into(), ERROR_INVALID_FLAGS.into())?;
        let lone = [0xd800u16];
        SetLastError(0);
        c.eq(
            WideCharToMultiByte(
                65001,
                WC_ERR_INVALID_CHARS,
                lone.as_ptr(),
                1,
                b.as_mut_ptr(),
                8,
                core::ptr::null(),
                core::ptr::null_mut(),
            ) as u64,
            0,
        )?;
        c.eq(GetLastError().into(), ERROR_NO_UNICODE_TRANSLATION.into())?;
        // A narrowing output too small keeps the bytes that fitted.
        let abc = [0x41u16, 0x42, 0x43];
        b = [0xee; 8];
        SetLastError(0);
        c.eq(
            WideCharToMultiByte(
                1252,
                0,
                abc.as_ptr(),
                3,
                b.as_mut_ptr(),
                2,
                core::ptr::null(),
                core::ptr::null_mut(),
            ) as u64,
            0,
        )?;
        c.eq(GetLastError().into(), ERROR_INSUFFICIENT_BUFFER.into())?;
        c.eq(b[0].into(), u64::from(b'A'))?;
        c.eq(b[1].into(), u64::from(b'B'))?;
        c.eq(b[2].into(), 0xee)?;
    }
    Ok(())
}

/// The narrow surface and the ANSI code page say the same thing: the
/// bytes an `A` function gives back for a wide value are the bytes
/// WideCharToMultiByte(CP_ACP) makes of it. True on Windows whatever its
/// ANSI code page is, and what gala's answer of UTF-8 for CP_ACP rests
/// on: its A functions, environment block and command line are UTF-8, so
/// an ANSI code page that was not UTF-8 would make these two disagree
/// (ROADMAP OF).
fn ansi_surface(c: &mut Checks) -> Result<(), u32> {
    let name = w("GalaNlsProbe");
    // "café" as UTF-16 and a NUL (`w` takes ASCII only: it widens bytes).
    let value: [u16; 5] = [0x63, 0x61, 0x66, 0xe9, 0];
    // SAFETY: plain kernel32 calls with buffers of ours.
    unsafe {
        c.ok(SetEnvironmentVariableW(name.as_ptr(), value.as_ptr()) != 0, GetLastError().into())?;
        let mut want = [0u8; 32];
        let n = WideCharToMultiByte(
            0, // CP_ACP
            0,
            value.as_ptr(),
            4,
            want.as_mut_ptr(),
            32,
            core::ptr::null(),
            core::ptr::null_mut(),
        );
        c.ok(n > 0, GetLastError().into())?;
        let mut got = [0u8; 32];
        let m = GetEnvironmentVariableA(c"GalaNlsProbe".as_ptr().cast(), got.as_mut_ptr(), 32);
        c.eq(m.into(), n as u64)?;
        c.ok(got[..n as usize] == want[..n as usize], got[0].into())?;
    }
    Ok(())
}

/// GetStringTypeW's CT_CTYPE2 (the bidirectional class) and CT_CTYPE3,
/// with real Windows' answers (measured; neither depends on the locale).
fn char_types(c: &mut Checks) -> Result<(), u32> {
    // CT_CTYPE2: 1 LEFTTORIGHT, 2 RIGHTTOLEFT, 3 EUROPENUMBER,
    // 4 EUROPESEPARATOR, 5 EUROPETERMINATOR, 7 COMMONSEPARATOR,
    // 8 BLOCKSEPARATOR, 9 SEGMENTSEPARATOR, 10 WHITESPACE,
    // 11 OTHERNEUTRAL, 0 for a character Windows' tables do not place.
    let two: &[(u16, u16)] = &[
        (b'A' as u16, 1),
        (b'z' as u16, 1),
        (b'5' as u16, 3),
        (b'+' as u16, 4),
        (b'-' as u16, 4),
        (b'$' as u16, 5),
        (b'%' as u16, 5),
        (b'#' as u16, 5),
        (b'.' as u16, 7),
        (b',' as u16, 7),
        (b'/' as u16, 7),
        (b':' as u16, 7),
        (b'\r' as u16, 8),
        (b'\n' as u16, 8),
        (b'\t' as u16, 9),
        (b' ' as u16, 10),
        (b'!' as u16, 11),
        (b';' as u16, 11),
        (b'_' as u16, 11),
        (b'(' as u16, 11),
        (0x01, 0),   // a control character
        (0xad, 0),   // the soft hyphen
        (0xa0, 7),   // the no-break space
        (0x5d0, 2),  // Hebrew alef
        (0x200e, 1), // the left-to-right mark
        (0x200f, 2), // the right-to-left mark
        (0x20ac, 5), // the euro sign
        (0x3000, 10),
    ];
    // CT_CTYPE3: C3_NONSPACING 1, C3_DIACRITIC 2, C3_SYMBOL 8,
    // C3_HALFWIDTH 0x40, C3_FULLWIDTH 0x80, C3_LEXICAL 0x400,
    // C3_ALPHA 0x8000.
    let three: &[(u16, u16)] = &[
        (b'A' as u16, 0x8040),
        (b'z' as u16, 0x8040),
        (b'5' as u16, 0x0040),
        (b' ' as u16, 0x0048),
        (b'.' as u16, 0x0048),
        (b'!' as u16, 0x0048),
        (b'"' as u16, 0x0448),
        (b'/' as u16, 0x0448),
        (b'_' as u16, 0x0448),
        (b'-' as u16, 0x0440),
        (b'\'' as u16, 0x0440),
        (0x01, 0),
        (0xad, 0x0408),
        (0xc0, 0x8003),
        (0xdf, 0x8000),
        (0x301, 0x0003),
        (0x2013, 0x0400),
        (0x2018, 0x0080),
        (0xff21, 0x8080),
    ];
    // SAFETY: plain kernel32 calls with buffers of ours.
    unsafe {
        for (kind, table) in [(CT_CTYPE2, two), (CT_CTYPE3, three)] {
            for &(ch, want) in table {
                let src = [ch];
                let mut got = [0xbeefu16; 2];
                c.ok(GetStringTypeW(kind, src.as_ptr(), 1, got.as_mut_ptr()) != 0, ch.into())?;
                // The failing character and what it answered, so a report
                // names both (`<character><class>`, four digits each).
                c.ok(got[0] == want, (u64::from(ch) << 16) | u64::from(got[0]))?;
            }
        }
        // A type there is no such thing as is ERROR_INVALID_FLAGS.
        let src = [b'a' as u16];
        let mut got = [0u16; 2];
        SetLastError(0);
        c.eq(GetStringTypeW(8, src.as_ptr(), 1, got.as_mut_ptr()) as u64, 0)?;
        c.eq(GetLastError().into(), ERROR_INVALID_FLAGS.into())?;
    }
    Ok(())
}

/// Collected by `on_calendar_info`: the strings' first characters and
/// their count, and the calendar ids.
static CAL_SEEN: AtomicU32 = AtomicU32::new(0);
static CAL_FIRST: AtomicU32 = AtomicU32::new(0);
static CAL_ID: AtomicU32 = AtomicU32::new(0);

extern "system" fn on_calendar_info(
    text: *const u16,
    calendar: u32,
    _reserved: *const u16,
    _param: isize,
) -> Bool {
    if CAL_SEEN.fetch_add(1, Ordering::SeqCst) == 0 {
        // SAFETY: the NUL-terminated string the system passes.
        CAL_FIRST.store(u32::from(unsafe { *text }), Ordering::SeqCst);
    }
    CAL_ID.store(calendar, Ordering::SeqCst);
    1
}

extern "system" fn on_calendar_text(text: *const u16) -> Bool {
    on_calendar_info(text, 1, core::ptr::null(), 0)
}

/// The Gregorian calendar of en-US (calendar 1): its name, two-digit year
/// window, formats, day and month names, era (GetCalendarInfoEx), and
/// the lists EnumCalendarInfoExEx gives.
fn calendars(c: &mut Checks) -> Result<(), u32> {
    let en_us = w("en-US");
    let get = |kind: u32, buf: &mut [u16; 64]| -> i32 {
        // SAFETY: a 64-character buffer.
        unsafe {
            GetCalendarInfoEx(
                en_us.as_ptr(),
                1,
                core::ptr::null(),
                kind,
                buf.as_mut_ptr(),
                64,
                core::ptr::null_mut(),
            )
        }
    };
    let mut buf = [0u16; 64];
    for (kind, text) in [
        (0x2, "Gregorian Calendar"), // CAL_SCALNAME
        (0x5, "M/d/yyyy"),           // CAL_SSHORTDATE
        (0x6, "dddd, MMMM d, yyyy"), // CAL_SLONGDATE
        (0x2f, "MMMM yyyy"),         // CAL_SYEARMONTH
        (0x38, "MMMM d"),            // CAL_SMONTHDAY
        (0x7, "Monday"),             // CAL_SDAYNAME1
        (0xd, "Sunday"),             // CAL_SDAYNAME7
        (0x14, "Sun"),               // CAL_SABBREVDAYNAME7
        (0x37, "Su"),                // CAL_SSHORTESTDAYNAME7
        (0x15, "January"),           // CAL_SMONTHNAME1
        (0x2e, ""),                  // CAL_SABBREVMONTHNAME13
        (0x22, "Jan"),               // CAL_SABBREVMONTHNAME1
        (0x39, "AD"),                // CAL_SABBREVERASTRING
        (0x1, "1"),                  // CAL_ICALINTVALUE
    ] {
        let n = get(kind, &mut buf);
        c.eq(n as u64, text.len() as u64 + 1)?;
        c.text(&buf, text)?;
    }
    // CAL_ITWODIGITYEARMAX as a number: 2049.
    let mut value = 0u32;
    // SAFETY: CAL_RETURN_NUMBER writes the DWORD.
    let n = unsafe {
        GetCalendarInfoEx(
            en_us.as_ptr(),
            1,
            core::ptr::null(),
            0x30 | 0x2000_0000,
            core::ptr::null_mut(),
            0,
            &mut value,
        )
    };
    c.ok(n == 2 && value == 2049, value.into())?;
    // A size query, and an unknown calendar.
    // SAFETY: as above.
    unsafe {
        let n = GetCalendarInfoEx(
            en_us.as_ptr(),
            1,
            core::ptr::null(),
            0x2,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
        );
        c.eq(n as u64, 19)?;
        let n = GetCalendarInfoEx(
            en_us.as_ptr(),
            99,
            core::ptr::null(),
            0x2,
            buf.as_mut_ptr(),
            64,
            core::ptr::null_mut(),
        );
        c.eq(n as u64, 0)?;
        c.eq(GetLastError().into(), 87)?; // ERROR_INVALID_PARAMETER

        // Enumerations: the calendars (ENUM_ALL_CALENDARS), the short dates.
        CAL_SEEN.store(0, Ordering::SeqCst);
        c.ok(
            EnumCalendarInfoExEx(
                on_calendar_info,
                en_us.as_ptr(),
                u32::MAX,
                core::ptr::null(),
                0x1,
                0,
            ) != 0,
            0,
        )?;
        c.ok(CAL_SEEN.load(Ordering::SeqCst) >= 1, 0)?;
        c.eq(CAL_FIRST.load(Ordering::SeqCst).into(), u64::from(b'1'))?;
        CAL_SEEN.store(0, Ordering::SeqCst);
        c.ok(
            EnumCalendarInfoExEx(on_calendar_info, en_us.as_ptr(), 1, core::ptr::null(), 0x5, 0)
                != 0,
            0,
        )?;
        c.ok(CAL_SEEN.load(Ordering::SeqCst) >= 2, CAL_SEEN.load(Ordering::SeqCst).into())?;
        c.eq(CAL_FIRST.load(Ordering::SeqCst).into(), u64::from(b'M'))?; // "M/d/yyyy" first
        c.eq(CAL_ID.load(Ordering::SeqCst).into(), 1)?;
        // By LCID: en-US's era (CAL_SERASTRING, "A.D."), as Delphi's
        // run-time library reads it; an unknown LCID is refused.
        CAL_SEEN.store(0, Ordering::SeqCst);
        c.ok(EnumCalendarInfoW(on_calendar_text, 0x409, 1, 0x4) != 0, 0)?;
        c.eq(CAL_SEEN.load(Ordering::SeqCst).into(), 1)?;
        c.eq(CAL_FIRST.load(Ordering::SeqCst).into(), u64::from(b'A'))?;
        c.ok(EnumCalendarInfoW(on_calendar_text, 0x12345, 1, 0x4) == 0, 0)?;
        c.eq(GetLastError().into(), 87)?;

        // Time formats ("h:mm:ss tt" first), without seconds ("h:mm tt").
        FORMATS.store(0, Ordering::SeqCst);
        c.ok(EnumTimeFormatsEx(on_time_format, en_us.as_ptr(), 0, 0) != 0, 0)?;
        c.ok(FORMATS.load(Ordering::SeqCst) >= 2 && FORMAT_LEN.load(Ordering::SeqCst) == 10, 0)?;
        FORMATS.store(0, Ordering::SeqCst);
        c.ok(EnumTimeFormatsEx(on_time_format, en_us.as_ptr(), 2, 0) != 0, 0)?; // TIME_NOSECONDS
        c.eq(FORMAT_LEN.load(Ordering::SeqCst).into(), 7)?;
        // Long dates ("dddd, MMMM d, yyyy" first), calendar 1.
        FORMATS.store(0, Ordering::SeqCst);
        c.ok(EnumDateFormatsExEx(on_date_format, en_us.as_ptr(), 2, 0) != 0, 0)?; // DATE_LONGDATE
        c.eq(FORMAT_LEN.load(Ordering::SeqCst).into(), 18)?;
    }
    Ok(())
}

static FORMATS: AtomicU32 = AtomicU32::new(0);
/// The length of the first format seen.
static FORMAT_LEN: AtomicU32 = AtomicU32::new(0);

fn note_format(text: *const u16) {
    if FORMATS.fetch_add(1, Ordering::SeqCst) == 0 {
        let mut n = 0;
        // SAFETY: the NUL-terminated string the system passes.
        while unsafe { *text.add(n) } != 0 {
            n += 1;
        }
        FORMAT_LEN.store(n as u32, Ordering::SeqCst);
    }
}

extern "system" fn on_time_format(text: *const u16, _param: isize) -> Bool {
    note_format(text);
    1
}

extern "system" fn on_date_format(text: *const u16, calendar: u32, _param: isize) -> Bool {
    note_format(text);
    Bool::from(calendar == 1)
}

/// FindNLSStringEx: where a string starts, ends with or contains another
/// (case-insensitively with LINGUISTIC_IGNORECASE), and the length found.
fn find_strings(c: &mut Checks) -> Result<(), u32> {
    let en_us = w("en-US");
    let source = w("Hello World");
    let find = |flags: u32, value: &str| -> (i32, i32) {
        let v = w(value);
        let mut found = -9;
        // SAFETY: NUL-terminated strings of ours.
        let at = unsafe {
            FindNLSStringEx(
                en_us.as_ptr(),
                flags,
                source.as_ptr(),
                -1,
                v.as_ptr(),
                -1,
                &mut found,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0,
            )
        };
        (at, found)
    };
    const STARTS: u32 = 0x10_0000;
    const ENDS: u32 = 0x20_0000;
    const FROM_START: u32 = 0x40_0000;
    const FROM_END: u32 = 0x80_0000;
    const IGNORE_CASE: u32 = 0x10; // LINGUISTIC_IGNORECASE
    c.ok(find(STARTS | IGNORE_CASE, "hello") == (0, 5), 0)?;
    c.eq(find(STARTS, "hello").0 as u64, u64::MAX)?; // case matters without the flag
    c.ok(find(ENDS | IGNORE_CASE, "WORLD") == (6, 5), find(ENDS | IGNORE_CASE, "WORLD").0 as u64)?;
    c.eq(find(FROM_START, "o").0 as u64, 4)?;
    c.eq(find(FROM_END, "o").0 as u64, 7)?;
    c.eq(find(FROM_START, "xyz").0 as u64, u64::MAX)?;
    // A locale that is valid but is not en-US. Windows searches and
    // reads locale data in any of them; gala serves en-US alone and
    // refuses the rest with ERROR_INVALID_PARAMETER, which comes back
    // as the -1 a string that is not there comes back with and as the 0
    // a buffer too small comes back with. That is why both refusals
    // leave a ledger row (the scenario expects them), and why the two
    // answers are measured here rather than assumed to agree.
    let de_de = w("de-DE");
    let world = w("World");
    let mut found = -9;
    // SAFETY: NUL-terminated strings of ours, and our own out-param.
    let at = unsafe {
        FindNLSStringEx(
            de_de.as_ptr(),
            FROM_START,
            source.as_ptr(),
            -1,
            world.as_ptr(),
            -1,
            &mut found,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
        )
    };
    let mut lang = [0u16; 16];
    // SAFETY: a NUL-terminated name and our buffer.
    let got =
        unsafe { GetLocaleInfoEx(de_de.as_ptr(), LOCALE_SISO639LANGNAME, lang.as_mut_ptr(), 16) };
    if on_gala() {
        c.eq(at as u64, u64::MAX)?;
        c.eq(got as u64, 0)?;
    } else {
        c.eq(at as u64, 6)?;
        c.eq(found as u64, 5)?;
        c.eq(got as u64, 3)?;
        c.text(&lang, "de")?;
    }
    Ok(())
}

/// GetNLSVersionEx (PostgreSQL records a collation's version): TRUE for
/// COMPARE_STRING with NLSVERSIONINFOEX's size, a nonzero version;
/// ERROR_INSUFFICIENT_BUFFER for another size, ERROR_INVALID_FLAGS for
/// another function.
fn nls_version(c: &mut Checks) -> Result<(), u32> {
    let name: [u16; 6] = [0x65, 0x6e, 0x2d, 0x55, 0x53, 0]; // en-US
    let mut info = [0u32; 8];
    info[0] = 32;
    // SAFETY: plain calls with our buffers.
    unsafe {
        c.ok(GetNLSVersionEx(1, name.as_ptr(), info.as_mut_ptr()) != 0, GetLastError().into())?;
        c.ok(info[0] == 32 && info[1] != 0, info[1].into())?;
        info[0] = 16;
        c.eq(GetNLSVersionEx(1, name.as_ptr(), info.as_mut_ptr()) as u64, 0)?;
        c.eq(GetLastError().into(), 122)?;
        info[0] = 32;
        c.eq(GetNLSVersionEx(2, name.as_ptr(), info.as_mut_ptr()) as u64, 0)?;
        c.eq(GetLastError().into(), 1004)?;
    }
    Ok(())
}

/// IdnToAscii: ASCII labels unchanged, others in Punycode with "xn--"
/// (RFC 3492's example: bücher -> xn--bcher-kva); the characters written
/// (with the NUL when the input has it), or the size needed.
fn idn(c: &mut Checks) -> Result<(), u32> {
    let ascii: [u16; 10] = [49, 50, 55, 46, 48, 46, 48, 46, 49, 0]; // "127.0.0.1"
    let mut out = [0u16; 64];
    // SAFETY: valid buffers.
    let n = unsafe { IdnToAscii(0, ascii.as_ptr(), -1, out.as_mut_ptr(), 64) };
    c.eq(n as u64, 10)?;
    c.ok(out[..10] == ascii, 0)?;
    let books: Vec16 = Vec16::from("b\u{fc}cher.example");
    // SAFETY: as above.
    let n = unsafe { IdnToAscii(0, books.0.as_ptr(), books.1 as i32, out.as_mut_ptr(), 64) };
    let want = Vec16::from("xn--bcher-kva.example");
    c.eq(n as u64, want.1 as u64)?;
    c.ok(out[..want.1] == want.0[..want.1], 0)?;
    // The size needed, with no buffer.
    // SAFETY: as above.
    let n = unsafe { IdnToAscii(0, books.0.as_ptr(), books.1 as i32, core::ptr::null_mut(), 0) };
    c.eq(n as u64, want.1 as u64)
}

/// A UTF-16 copy of a string (up to 63 units) and its length.
struct Vec16([u16; 64], usize);

impl Vec16 {
    fn from(s: &str) -> Self {
        let mut v = [0u16; 64];
        let mut n = 0;
        for u in s.encode_utf16().take(63) {
            v[n] = u;
            n += 1;
        }
        Vec16(v, n)
    }
}

/// MultiByteToWideChar and WideCharToMultiByte where the pinned Windows
/// and gala answer the same: ASCII under any of the code pages (the
/// ANSI one, UTF-8, Latin-1 by number), a sizing call that counts
/// without writing, the NUL a source length of -1 counts as well, a
/// destination too small, and the refusal MB_ERR_INVALID_CHARS gives an
/// invalid sequence. ASCII is the whole of the agreement: gala's ANSI
/// code page is UTF-8 where Windows' is 1252, so a byte past ASCII
/// converts differently, and the three calls at the end are made for
/// that reason -- each leaves a ledger row naming the code page it was
/// asked for, which is what scenario `kernel32_locale_test` holds gala
/// to. Their answers are deliberately not checked: the answer is the
/// divergence itself, and a check here would write it down as correct.
fn conversions(c: &mut Checks) -> Result<(), u32> {
    const CP_ACP: u32 = 0;
    const CP_UTF8: u32 = 65001;
    const LATIN1: u32 = 1252;
    const MB_ERR_INVALID_CHARS: u32 = 8;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const ERROR_NO_UNICODE_TRANSLATION: u32 = 1113;
    let name = b"Default.dotx";
    let zname = b"Default.dotx\0";
    let mut wide = [0u16; 32];
    let mut back = [0u8; 32];
    // SAFETY: every buffer is as long as the count passed with it, and
    // the sources are the literals above.
    unsafe {
        for cp in [CP_ACP, CP_UTF8, LATIN1] {
            let n = MultiByteToWideChar(
                cp,
                0,
                name.as_ptr(),
                name.len() as i32,
                wide.as_mut_ptr(),
                wide.len() as i32,
            );
            c.eq(n as u64, name.len() as u64)?;
            for (i, &b) in name.iter().enumerate() {
                c.eq(wide[i].into(), u64::from(b))?;
            }
            // A sizing call counts the same and writes nothing.
            c.eq(
                MultiByteToWideChar(
                    cp,
                    0,
                    name.as_ptr(),
                    name.len() as i32,
                    core::ptr::null_mut(),
                    0,
                ) as u64,
                name.len() as u64,
            )?;
            // -1: the terminating NUL is counted too.
            c.eq(
                MultiByteToWideChar(cp, 0, zname.as_ptr(), -1, wide.as_mut_ptr(), wide.len() as i32)
                    as u64,
                zname.len() as u64,
            )?;
        }
        // A destination too small: nothing converted, and the error says
        // which wall it hit.
        SetLastError(0);
        c.eq(
            MultiByteToWideChar(CP_UTF8, 0, name.as_ptr(), name.len() as i32, wide.as_mut_ptr(), 4)
                as u64,
            0,
        )?;
        c.eq(GetLastError().into(), ERROR_INSUFFICIENT_BUFFER.into())?;
        // MB_ERR_INVALID_CHARS over bytes that are no UTF-8: refused.
        let bad = [0x80u8, 0x81, 0x82];
        SetLastError(0);
        c.eq(
            MultiByteToWideChar(
                CP_UTF8,
                MB_ERR_INVALID_CHARS,
                bad.as_ptr(),
                bad.len() as i32,
                wide.as_mut_ptr(),
                wide.len() as i32,
            ) as u64,
            0,
        )?;
        c.eq(GetLastError().into(), ERROR_NO_UNICODE_TRANSLATION.into())?;
        // The way back, ASCII under UTF-8: the same bytes.
        let n = MultiByteToWideChar(
            CP_UTF8,
            0,
            name.as_ptr(),
            name.len() as i32,
            wide.as_mut_ptr(),
            wide.len() as i32,
        );
        c.eq(
            WideCharToMultiByte(
                CP_UTF8,
                0,
                wide.as_ptr(),
                n,
                back.as_mut_ptr(),
                back.len() as i32,
                core::ptr::null(),
                core::ptr::null_mut(),
            ) as u64,
            name.len() as u64,
        )?;
        c.ok(back[..name.len()] == name[..], back[0].into())?;
        // The ANSI and OEM code pages are a number each, and both are
        // valid to convert under; gala's ANSI page is UTF-8 (65001), a
        // configuration Windows itself ships, so the number itself is
        // not asserted here. What each page converts is `code_pages`.
        c.ok(GetACP() > 0, GetACP().into())?;
        c.ok(GetOEMCP() > 0, GetOEMCP().into())?;
    }
    Ok(())
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    idn(&mut c)?;
    nls_version(&mut c)?;
    find_strings(&mut c)?;
    calendars(&mut c)?;
    code_page_info(&mut c)?;
    conversions(&mut c)?;
    code_pages(&mut c)?;
    ansi_surface(&mut c)?;
    char_types(&mut c)?;
    ui_languages(&mut c)?;
    locales(&mut c)?;
    strings(&mut c)?;
    times(&mut c)
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            out(b"kernel32_locale_test: ok\r\n");
            0
        }
        Err(id) => id,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}

/// ` (line L)`: the source line of the failing check, from
/// `#[track_caller]` on Checks' methods (so a report names the line
/// without anyone counting checks).
fn check_line(line: u32) {
    let mut b = *b" (line 0000000000)";
    let mut digits = [0u8; 10];
    let (mut n, mut len) = (line, 0);
    loop {
        digits[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..len {
        b[7 + i] = digits[len - 1 - i];
    }
    b[7 + len] = b')';
    out(&b[..8 + len]);
}
