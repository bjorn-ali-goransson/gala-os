//! Code pages, system time conversion and the remaining functions OpenSSL
//! imports. Every conversion is done in the code page it is given: the
//! single-byte pages of `codepages::tables`, UTF-8 for 65001, and
//! CP_ACP/CP_OEMCP/CP_THREAD_ACP resolved first. gala's ANSI code page is
//! UTF-8 (65001), a configuration Windows itself ships ("Use Unicode
//! UTF-8 for worldwide language support"), and every `A` function here
//! takes UTF-8 to match it (ARCHITECTURE "Code pages").

use super::codepages::{
    self, CP_UTF8, DEFAULT_CHAR, Page, Sink, UNICODE_DEFAULT, UTF8_MAX_CHAR, UTF8_NAME,
    UTF8_UNICODE_DEFAULT,
};
use super::*;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtQuerySystemTime(time: *mut i64) -> u32;
}

const ERROR_NO_UNICODE_TRANSLATION: u32 = 1113;
const ERROR_INVALID_FLAGS: u32 = 1004;

// MultiByteToWideChar's flags. Every page takes these four and refuses
// the rest with ERROR_INVALID_FLAGS; MB_PRECOMPOSED and MB_COMPOSITE
// together are refused by a single-byte page and ignored by UTF-8
// (measured, kernel32_locale_test).
const MB_PRECOMPOSED: u32 = 1;
const MB_COMPOSITE: u32 = 2;
const MB_USEGLYPHCHARS: u32 = 4;
const MB_ERR_INVALID_CHARS: u32 = 8;

// WideCharToMultiByte's flags. A single-byte page takes WC_COMPOSITECHECK
// and WC_NO_BEST_FIT_CHARS, and the three composition modifiers only
// beside WC_COMPOSITECHECK; UTF-8 takes those and WC_ERR_INVALID_CHARS,
// which a single-byte page refuses (measured).
const WC_DISCARDNS: u32 = 0x10;
const WC_SEPCHARS: u32 = 0x20;
const WC_DEFAULTCHAR: u32 = 0x40;
const WC_ERR_INVALID_CHARS: u32 = 0x80;
const WC_COMPOSITECHECK: u32 = 0x200;
const WC_NO_BEST_FIT_CHARS: u32 = 0x400;

/// GetACP: gala's ANSI code page is UTF-8. That is not a stand-in for a
/// code page it cannot serve -- the converters serve the single-byte
/// pages too (`codepages`) -- but the machine's configuration: Windows 11
/// ships the same one as "Use Unicode UTF-8 for worldwide language
/// support", and it is what every narrow surface here already speaks (the
/// A command line, the environment block, `ansi_to_wide`). Moving it to
/// the en-US default of 1252 means moving all of those with it (ROADMAP
/// OF); the locale's own answer for en-US is already 1252
/// (LOCALE_IDEFAULTANSICODEPAGE, locale.rs).
#[unsafe(no_mangle)]
pub extern "system" fn GetACP() -> u32 {
    CP_UTF8
}

/// GetOEMCP: the OEM code page, UTF-8 for the same reason as GetACP
/// (en-US's own is 437, LOCALE_IDEFAULTCODEPAGE).
#[unsafe(no_mangle)]
pub extern "system" fn GetOEMCP() -> u32 {
    CP_UTF8
}

/// MaxCharSize of a page gala serves, or None with the ledger row and
/// ERROR_INVALID_PARAMETER already set for one it does not. Windows
/// answers for every page it has, UTF-16 (1200, 1201) excepted, which is
/// ERROR_INVALID_PARAMETER there too (measured).
fn max_char_size(cp: u32) -> Option<u32> {
    if cp == CP_UTF8 {
        return Some(UTF8_MAX_CHAR);
    }
    if codepages::page(cp).is_some() {
        return Some(1);
    }
    codepages::unserved(cp);
    fail_with(ERROR_INVALID_PARAMETER, None)
}

/// GetCPInfo(CodePage, lpCPInfo): CPINFO (MaxCharSize, DefaultChar[2],
/// LeadByte[12]) of the page asked about -- one byte a character and no
/// lead bytes for a single-byte page, four for UTF-8, '?' as the default
/// character for both (measured). A page gala has no table for is
/// ERROR_INVALID_PARAMETER with a ledger row, because claiming a size for
/// a page the converters cannot convert would only move the failure.
#[unsafe(no_mangle)]
pub extern "system" fn GetCPInfo(code_page: u32, info: *mut u8) -> Bool {
    if info.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let Some(max) = max_char_size(codepages::resolve(code_page)) else {
        return FALSE;
    };
    // SAFETY: the caller's CPINFO (20 bytes: MaxCharSize, DefaultChar[2],
    // LeadByte[12]).
    unsafe {
        core::ptr::write_bytes(info, 0, 20);
        info.cast::<u32>().write_unaligned(max);
        *info.add(4) = DEFAULT_CHAR;
    }
    TRUE
}

/// GetCPInfoExW: CPINFOEXW (MaxCharSize, DefaultChar[2], LeadByte[12],
/// UnicodeDefaultChar, CodePage, CodePageName[260]) of a code page gala
/// serves. UnicodeDefaultChar is U+003F for a single-byte page and
/// U+FFFD for UTF-8, and the name is the page's own, both measured;
/// CodePage is the resolved page, so CP_ACP reports the ANSI one.
#[unsafe(no_mangle)]
pub extern "system" fn GetCPInfoExW(code_page: u32, _flags: u32, info: *mut u8) -> Bool {
    if info.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let cp = codepages::resolve(code_page);
    let Some(max) = max_char_size(cp) else {
        return FALSE;
    };
    let (name, unicode_default) = match codepages::page(cp) {
        Some(p) => (p.name, UNICODE_DEFAULT),
        None => (UTF8_NAME, UTF8_UNICODE_DEFAULT),
    };
    // SAFETY: the caller's CPINFOEXW (24 + 520 bytes).
    unsafe {
        core::ptr::write_bytes(info, 0, 24 + 520);
        info.cast::<u32>().write_unaligned(max);
        *info.add(4) = DEFAULT_CHAR;
        (info.add(18) as *mut u16).write_unaligned(unicode_default);
        (info.add(20) as *mut u32).write_unaligned(cp);
        for (i, b) in name.bytes().enumerate() {
            (info.add(24 + 2 * i) as *mut u16).write_unaligned(b.into());
        }
    }
    TRUE
}

/// IsValidCodePage: the pages the converters serve, which is what makes
/// this answer and theirs one fact rather than two. CP_ACP, CP_OEMCP,
/// CP_MACCP and CP_THREAD_ACP are not code page numbers and are FALSE
/// here, as on Windows (measured), so they are not resolved; and no row
/// is recorded, because a program asking whether a page exists has not
/// asked for anything gala failed to do -- the row belongs to the call
/// that wants the page (the converters, GetCPInfo, IsDBCSLeadByteEx).
#[unsafe(no_mangle)]
pub extern "system" fn IsValidCodePage(code_page: u32) -> Bool {
    if code_page == CP_UTF8 || codepages::page(code_page).is_some() { TRUE } else { FALSE }
}

/// IsDBCSLeadByteEx: no page gala serves has lead bytes (every one is
/// single-byte or UTF-8), so this is always FALSE; a page it does not
/// serve is recorded, since a program asking about lead bytes is about to
/// walk a double-byte string gala cannot convert.
#[unsafe(no_mangle)]
pub extern "system" fn IsDBCSLeadByteEx(code_page: u32, _byte: u8) -> Bool {
    let cp = codepages::resolve(code_page);
    if cp != CP_UTF8 && codepages::page(cp).is_none() {
        codepages::unserved(cp);
    }
    FALSE
}

/// MultiByteToWideChar(CodePage, dwFlags, lpMultiByteStr, cbMultiByte,
/// lpWideCharStr, cchWideChar): the bytes of a code page as UTF-16. A
/// negative count means the string is NUL-terminated and the NUL is
/// counted and written; a zero output size asks for the length; an output
/// too small keeps the units that fit and answers 0 with
/// ERROR_INSUFFICIENT_BUFFER. Without MB_ERR_INVALID_CHARS the call never
/// fails and never truncates (measured): a byte that is not UTF-8 costs
/// exactly one U+FFFD and the rest of the string still converts, and a
/// single-byte page maps every one of its 256 bytes.
#[unsafe(no_mangle)]
pub extern "system" fn MultiByteToWideChar(
    code_page: u32,
    flags: u32,
    src: *const u8,
    src_len: i32,
    dst: *mut u16,
    dst_len: i32,
) -> i32 {
    if src.is_null() || src_len == 0 || dst_len < 0 || (dst.is_null() && dst_len > 0) {
        return fail_with(ERROR_INVALID_PARAMETER, 0);
    }
    let cp = codepages::resolve(code_page);
    const TAKEN: u32 = MB_PRECOMPOSED | MB_COMPOSITE | MB_USEGLYPHCHARS | MB_ERR_INVALID_CHARS;
    let both = flags & (MB_PRECOMPOSED | MB_COMPOSITE) == MB_PRECOMPOSED | MB_COMPOSITE;
    if flags & !TAKEN != 0 || (both && cp != CP_UTF8) {
        return fail_with(ERROR_INVALID_FLAGS, 0);
    }
    // SAFETY: the caller's string (NUL-terminated for a negative count).
    let bytes = unsafe {
        let n = if src_len < 0 { strlen(src) + 1 } else { src_len as usize };
        core::slice::from_raw_parts(src, n)
    };
    let mut out = Sink::new(dst, dst_len);
    if cp == CP_UTF8 {
        if utf8_into(bytes, flags & MB_ERR_INVALID_CHARS != 0, &mut out).is_err() {
            return fail_with(ERROR_NO_UNICODE_TRANSLATION, 0);
        }
    } else if let Some(p) = codepages::page(cp) {
        for &b in bytes {
            let u = codepages::decode(p, b);
            // MB_COMPOSITE asks for the canonical decomposition (1252's
            // 0xe9 is U+0065 U+0301, measured); the default, whether
            // MB_PRECOMPOSED is given or not, is the character itself.
            if flags & MB_COMPOSITE != 0 {
                super::nls::decompose(u.into(), false, |c| out.put(c as u16));
            } else {
                out.put(u);
            }
        }
    } else {
        codepages::unserved(cp);
        return fail_with(ERROR_INVALID_PARAMETER, 0);
    }
    out.done()
}

/// WideCharToMultiByte: UTF-16 as the bytes of a code page. The counting,
/// the negative source length and the output too small work as
/// MultiByteToWideChar's; a character the page does not hold becomes
/// `default_char` (or the page's own '?') and sets `used_default`, which
/// best-fit mapping would often avoid on Windows (`codepages::no_best_fit`).
#[unsafe(no_mangle)]
pub extern "system" fn WideCharToMultiByte(
    code_page: u32,
    flags: u32,
    src: *const u16,
    src_len: i32,
    dst: *mut u8,
    dst_len: i32,
    default_char: *const u8,
    used_default: *mut Bool,
) -> i32 {
    if src.is_null() || src_len == 0 || dst_len < 0 || (dst.is_null() && dst_len > 0) {
        return fail_with(ERROR_INVALID_PARAMETER, 0);
    }
    let cp = codepages::resolve(code_page);
    let modes = WC_DISCARDNS | WC_SEPCHARS | WC_DEFAULTCHAR;
    let mut taken = WC_COMPOSITECHECK | WC_NO_BEST_FIT_CHARS;
    if cp == CP_UTF8 {
        taken |= modes | WC_ERR_INVALID_CHARS;
    } else if flags & WC_COMPOSITECHECK != 0 {
        taken |= modes;
    }
    if flags & !taken != 0 {
        return fail_with(ERROR_INVALID_FLAGS, 0);
    }
    let n = if src_len < 0 { wide_len(src) + 1 } else { src_len as usize };
    // SAFETY: the caller's string of `n` characters.
    let wide = unsafe { core::slice::from_raw_parts(src, n) };
    if !used_default.is_null() {
        // SAFETY: the caller's flag.
        unsafe { *used_default = FALSE };
    }
    let mut out = Sink::new(dst, dst_len);
    if cp == CP_UTF8 {
        for c in char::decode_utf16(wide.iter().copied()) {
            let c = match c {
                Ok(c) => c,
                // WC_ERR_INVALID_CHARS refuses an unpaired surrogate;
                // without it the surrogate is U+FFFD's bytes (measured).
                Err(_) if flags & WC_ERR_INVALID_CHARS != 0 => {
                    return fail_with(ERROR_NO_UNICODE_TRANSLATION, 0);
                }
                Err(_) => char::REPLACEMENT_CHARACTER,
            };
            let mut b = [0u8; 4];
            for &byte in c.encode_utf8(&mut b).as_bytes() {
                out.put(byte);
            }
        }
    } else if let Some(p) = codepages::page(cp) {
        narrow(p, flags, wide, default_char, used_default, &mut out);
    } else {
        codepages::unserved(cp);
        return fail_with(ERROR_INVALID_PARAMETER, 0);
    }
    out.done()
}

/// UTF-8 bytes as UTF-16 into `out`, with Windows' measured handling of
/// ill-formed input: one U+FFFD for each ill-formed sequence, and the
/// sequence is the lead byte together with the bytes after it that are
/// continuation bytes (0x80-0xbf), no more than the lead announces, and
/// stopping at a second byte outside the range the lead allows (the
/// ranges that keep out the overlong forms, the surrogates and anything
/// past U+10FFFF). A byte that starts no sequence at all (0x80-0xc1,
/// 0xf5-0xff) is one U+FFFD on its own. The byte that ended a sequence
/// early is consumed rather than read again, which is where this parts
/// from Unicode's own recommendation: `e0 80 80` is two U+FFFD here and
/// on Windows, three by that rule (so `str::utf8_chunks` cannot stand in
/// for this). Err is MB_ERR_INVALID_CHARS asking to refuse instead; it
/// refuses at the first ill-formed sequence, with what came before it
/// already written, as Windows does.
fn utf8_into(bytes: &[u8], refuse: bool, out: &mut Sink<u16>) -> Result<(), ()> {
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        i += 1;
        if b < 0x80 {
            out.put(b.into());
            continue;
        }
        // How long the lead announces the sequence is, and the range its
        // second byte must be in.
        let (len, second) = match b {
            0xc2..=0xdf => (2u32, (0x80, 0xbf)),
            0xe0 => (3, (0xa0, 0xbf)),
            0xed => (3, (0x80, 0x9f)),
            0xe1..=0xef => (3, (0x80, 0xbf)),
            0xf0 => (4, (0x90, 0xbf)),
            0xf4 => (4, (0x80, 0x8f)),
            0xf1..=0xf3 => (4, (0x80, 0xbf)),
            _ => {
                if refuse {
                    return Err(());
                }
                out.put(0xfffd);
                continue;
            }
        };
        let mut c = u32::from(b) & (0x7f >> len);
        let mut whole = true;
        for k in 1..len {
            let Some(&n) = bytes.get(i) else {
                whole = false;
                break;
            };
            if !(0x80..=0xbf).contains(&n) {
                // Not a continuation byte: it belongs to what follows.
                whole = false;
                break;
            }
            i += 1;
            if k == 1 && !(second.0..=second.1).contains(&n) {
                whole = false;
                break;
            }
            c = (c << 6) | u32::from(n & 0x3f);
        }
        if !whole {
            if refuse {
                return Err(());
            }
            out.put(0xfffd);
        } else if let Some(c) = char::from_u32(c) {
            let mut units = [0u16; 2];
            let n = c.encode_utf16(&mut units).len();
            for &u in units.iter().take(n) {
                out.put(u);
            }
        } else {
            // The second-byte ranges above leave no such value; if one
            // ever got here it would be a bug in them, not in the input.
            if refuse {
                return Err(());
            }
            out.put(0xfffd);
        }
    }
    Ok(())
}

/// The narrowing into a single-byte page, with WC_COMPOSITECHECK's
/// composition: a starter and the combining marks after it are composed
/// first, and a mark that does not compose is written on its own
/// (WC_SEPCHARS, the default), dropped (WC_DISCARDNS), or makes the whole
/// run the default character (WC_DEFAULTCHAR) -- all measured.
fn narrow(
    p: &Page,
    flags: u32,
    wide: &[u16],
    default_char: *const u8,
    used_default: *mut Bool,
    out: &mut Sink<u8>,
) {
    let default = if default_char.is_null() {
        DEFAULT_CHAR
    } else {
        // SAFETY: the caller's default character (one byte for a
        // single-byte page).
        unsafe { *default_char }
    };
    let mut defaulted = false;
    if flags & WC_COMPOSITECHECK == 0 {
        for &u in wide {
            defaulted |= put_byte(p, u, default, out);
        }
    } else {
        let mut starter: Option<u16> = None;
        for &u in wide {
            let mark = super::nls::ccc(u.into()) != 0;
            match starter {
                Some(s) if mark => match super::nls::composite(s.into(), u.into()) {
                    Some(c) if c < 0x1_0000 => starter = Some(c as u16),
                    _ if flags & WC_DEFAULTCHAR != 0 => {
                        // The whole run becomes one default character.
                        starter = None;
                        defaulted = true;
                        out.put(default);
                    }
                    _ if flags & WC_DISCARDNS != 0 => {}
                    _ => {
                        defaulted |= put_byte(p, s, default, out);
                        starter = Some(u);
                    }
                },
                Some(s) => {
                    defaulted |= put_byte(p, s, default, out);
                    starter = Some(u);
                }
                None if mark && flags & WC_DEFAULTCHAR != 0 => {
                    defaulted = true;
                    out.put(default);
                }
                None if mark && flags & WC_DISCARDNS != 0 => {}
                None => starter = Some(u),
            }
        }
        if let Some(s) = starter {
            defaulted |= put_byte(p, s, default, out);
        }
    }
    if defaulted && !used_default.is_null() {
        // SAFETY: the caller's flag.
        unsafe { *used_default = TRUE };
    }
}

/// One character into `out` as its byte in `p`, or as `default` with the
/// ledger row when the page does not hold it; whether it defaulted.
fn put_byte(p: &Page, u: u16, default: u8, out: &mut Sink<u8>) -> bool {
    match codepages::encode(p, u) {
        Some(b) => {
            out.put(b);
            false
        }
        None => {
            codepages::no_best_fit(u);
            out.put(default);
            true
        }
    }
}

/// Days since 1970-01-01 of a civil date.
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// FILETIME (100 ns since 1601) of 1970-01-01.
const UNIX_EPOCH_FILETIME: i64 = 116_444_736_000_000_000;

/// GetSystemTime: SYSTEMTIME {year, month, day of week, day, hour,
/// minute, second, milliseconds} (UTC).
#[unsafe(no_mangle)]
pub extern "system" fn GetSystemTime(st: *mut u16) {
    let mut t = 0i64;
    // SAFETY: a valid output pointer.
    unsafe { NtQuerySystemTime(&mut t) };
    write_system_time(t, st);
}

/// FileTimeToSystemTime(*lpFileTime, *lpSystemTime): the UTC fields.
#[unsafe(no_mangle)]
pub extern "system" fn FileTimeToSystemTime(ft: *const u64, st: *mut u16) -> Bool {
    if ft.is_null() || st.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's FILETIME (maybe unaligned).
    let t = unsafe { ft.read_unaligned() };
    if t >= 0x8000_0000_0000_0000 {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    write_system_time(t as i64, st);
    TRUE
}

/// FileTimeToDosDateTime: the MS-DOS date (bits 9-15 the year since
/// 1980, 5-8 the month, 0-4 the day) and time (11-15 the hour, 5-10 the
/// minute, 0-4 the second / 2) of a FILETIME, rounded up to the next
/// two-second step as Windows does. Outside 1980-2107 (or a NULL output):
/// ERROR_INVALID_PARAMETER.
#[unsafe(no_mangle)]
pub extern "system" fn FileTimeToDosDateTime(
    ft: *const u64,
    date: *mut u16,
    time: *mut u16,
) -> Bool {
    if ft.is_null() || date.is_null() || time.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's FILETIME (maybe unaligned).
    let t = unsafe { ft.read_unaligned() };
    const STEP: u64 = 20_000_000; // two seconds in 100 ns units
    let Some(up) = t.checked_add(STEP - 1).map(|v| v / STEP * STEP) else {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    };
    let mut st = [0u16; 8];
    if up >= 0x8000_0000_0000_0000 {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    write_system_time(up as i64, st.as_mut_ptr());
    let [year, month, _, day, hour, minute, second, _] = st;
    if !(1980..=2107).contains(&year) {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's two WORDs.
    unsafe {
        *date = ((year - 1980) << 9) | (month << 5) | day;
        *time = (hour << 11) | (minute << 5) | (second / 2);
    }
    TRUE
}

/// DosDateTimeToFileTime(wFatDate, wFatTime, lpFileTime): the FILETIME of
/// an MS-DOS date and time (the fields FileTimeToDosDateTime writes; no
/// time zone applied). Fields out of range are ERROR_INVALID_PARAMETER
/// (as SystemTimeToFileTime).
#[unsafe(no_mangle)]
pub extern "system" fn DosDateTimeToFileTime(date: u16, time: u16, ft: *mut u64) -> Bool {
    if ft.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let st = [
        (date >> 9) + 1980,
        (date >> 5) & 0xf,
        0,
        date & 0x1f,
        time >> 11,
        (time >> 5) & 0x3f,
        (time & 0x1f) * 2,
        0,
    ];
    SystemTimeToFileTime(st.as_ptr(), ft)
}

/// SYSTEMTIME fields of `t` (100 ns since 1601) into the caller's `st`.
fn write_system_time(t: i64, st: *mut u16) {
    let since_epoch = t - UNIX_EPOCH_FILETIME;
    let days = since_epoch.div_euclid(864_000_000_000);
    let rest = since_epoch.rem_euclid(864_000_000_000);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let fields = [
        year,
        month,
        (days + 4).rem_euclid(7),
        day,
        rest / 36_000_000_000,
        rest / 600_000_000 % 60,
        rest / 10_000_000 % 60,
        rest / 10_000 % 1000,
    ];
    for (i, v) in fields.iter().enumerate() {
        // SAFETY: the caller's SYSTEMTIME (eight WORDs).
        unsafe { *st.add(i) = *v as u16 };
    }
}

/// SystemTimeToFileTime: SYSTEMTIME (the day of week is ignored) to
/// 100 ns since 1601.
#[unsafe(no_mangle)]
pub extern "system" fn SystemTimeToFileTime(st: *const u16, ft: *mut u64) -> Bool {
    // SAFETY: the caller's SYSTEMTIME.
    let f = |i: usize| i64::from(unsafe { *st.add(i) });
    let (year, month, day) = (f(0), f(1), f(3));
    if !(1601..=30827).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let secs = days_from_civil(year, month, day) * 86_400 + f(4) * 3600 + f(5) * 60 + f(6);
    let t = secs * 10_000_000 + f(7) * 10_000 + UNIX_EPOCH_FILETIME;
    // SAFETY: the caller's FILETIME.
    unsafe { core::ptr::write_unaligned(ft, t as u64) };
    TRUE
}

/// GetVersion: 6.2 build 9200 (like GetVersionExA, as Windows answers
/// programs without a compatibility manifest).
#[unsafe(no_mangle)]
pub extern "system" fn GetVersion() -> u32 {
    let (major, minor, build) = super::mapping::reported_version();
    (build << 16) | (minor << 8) | major
}

/// GetModuleHandleExW: by name, or (GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS)
/// the image containing an address; pinning and reference counts do not
/// apply (gala does not unload images that are in use anyway).
#[unsafe(no_mangle)]
pub extern "system" fn GetModuleHandleExW(
    flags: u32,
    name: *const u16,
    module: *mut Handle,
) -> Bool {
    const FROM_ADDRESS: u32 = 4;
    if module.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let found = if flags & FROM_ADDRESS != 0 {
        // The loaded module containing the address (the loader's list:
        // other memory, such as a JIT's code or an image section mapped
        // as a view, is in no module).
        let mut base: Handle = core::ptr::null_mut();
        // SAFETY: `base` is writable.
        unsafe { RtlPcToFileHeader(name as usize, &mut base) };
        if base.is_null() {
            // SAFETY: the caller's output pointer.
            unsafe { *module = core::ptr::null_mut() };
            // No name to record (the caller asked by address), so the
            // address is the detail; a miss by name records the name in
            // GetModuleHandleW.
            super::note(b"kernel32.dll!GetModuleHandleEx(address in no module)", name as u64);
            return fail_with(126 /* ERROR_MOD_NOT_FOUND */, FALSE);
        }
        base
    } else {
        super::mapping::GetModuleHandleW(name)
    };
    // SAFETY: the caller's output pointer.
    unsafe { *module = found };
    if found.is_null() {
        return FALSE;
    }
    // A reference the caller drops with FreeLibrary, unless
    // GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT (2); FLAG_PIN (1) pins.
    if flags & UNCHANGED_REFCOUNT == 0 {
        // SAFETY: a plain call.
        let status = unsafe { LdrAddRefDll(flags & PIN, found) };
        if status != STATUS_SUCCESS {
            return fail(status, FALSE);
        }
    }
    TRUE
}

const PIN: u32 = 1;
const UNCHANGED_REFCOUNT: u32 = 2;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn LdrAddRefDll(flags: u32, module: Handle) -> u32;
    fn RtlPcToFileHeader(pc: usize, base: *mut Handle) -> Handle;
}

// Fibers: not yet (OpenSSL's asynchronous jobs use them; Nginx does not
// start any). Each fails as documented and is reported.

#[unsafe(no_mangle)]
pub extern "system" fn ConvertThreadToFiberEx(_parameter: *mut c_void, _flags: u32) -> *mut c_void {
    unsupported(b"kernel32.dll!ConvertThreadToFiberEx", 0);
    fail_with(ERROR_NOT_SUPPORTED, core::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn ConvertFiberToThread() -> Bool {
    unsupported(b"kernel32.dll!ConvertFiberToThread", 0);
    fail_with(ERROR_NOT_SUPPORTED, FALSE)
}

#[unsafe(no_mangle)]
pub extern "system" fn CreateFiberEx(
    _commit: usize,
    _reserve: usize,
    _flags: u32,
    _start: usize,
    _parameter: *mut c_void,
) -> *mut c_void {
    unsupported(b"kernel32.dll!CreateFiberEx", 0);
    fail_with(ERROR_NOT_SUPPORTED, core::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn DeleteFiber(_fiber: *mut c_void) {
    unsupported(b"kernel32.dll!DeleteFiber", 0);
}

#[unsafe(no_mangle)]
pub extern "system" fn SwitchToFiber(_fiber: *mut c_void) {
    unsupported(b"kernel32.dll!SwitchToFiber", 0);
}
