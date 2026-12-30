//! gala's advapi32.dll: the registry and the event log, which gala does not
//! have yet (the functions exist, as programs import them, and fail as
//! documented, reported to the kernel's missing-features ledger), and the
//! CryptoAPI's random number generator: a CRYPT_VERIFYCONTEXT provider
//! whose CryptGenRandom draws from gala's ProcessPrng (what OpenSSL seeds
//! from). Keys, hashes and signatures are not there yet (reported).

#![no_std]
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use core::ffi::c_void;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GalaRecordMissing(name: *const u8, length: usize, what: u32, detail: u64) -> u32;
    // The trace session gala starts on a program's behalf (`etw=`,
    // nt::etw): what the run asks for, and the events it is given.
    pub(crate) fn GalaEtw(op: usize, a: usize, b: usize, c: usize) -> u32;
}

// rpcrt4.dll, which Windows' advapi32 imports (RpcStringFreeW,
// UuidToStringW and the service control RPC's stubs; its import table,
// measured on 26100). gala's advapi32 calls nothing in it, but the
// dependency is part of what a program sees: rpcrt4 is mapped in every
// process that loads advapi32, and programs read the module graph -- Click-
// to-Run's AppV ISV server takes rpcrt4's handle with GetModuleHandle and
// gives up with ERROR_MOD_NOT_FOUND when it is NULL (ARCHITECTURE "The
// module graph", ROADMAP OF; `kernel32_test`). gala has no 32-bit rpcrt4
// yet, so the 32-bit build goes without it.
// Nothing here calls it: build.rs pins the import on the link command
// line, so the linker keeps it.
#[cfg(not(target_arch = "x86"))]
#[allow(dead_code)]
#[link(name = "rpcrt4", kind = "raw-dylib")]
unsafe extern "system" {
    fn RpcStringFreeW(text: *mut *mut u16) -> i32;
}

// The C runtime helpers the compiler may call, exported by ntdll. On x86
// they come from ntrt's x86 runtime: a raw-dylib import does not give the
// symbols the compiler calls there (ARCHITECTURE "Plan: WOW64").
#[cfg(not(target_arch = "x86"))]
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn strlen(s: *const u8) -> usize;
    // MSVC-target unwind tables reference it (gala's ntdll provides it).
    fn __CxxFrameHandler3();
    // The stack probe for frames over a page (ntdll exports it).
    fn __chkstk();
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn SetLastError(code: u32);
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn GetFileAttributesW(name: *const u16) -> u32;
}

mod cred;
mod etw;
mod layout;
mod objsec;
mod perf;
mod policy;
mod private;
mod registry;
mod sddl;
mod security;
mod service;
mod service_run;
mod token;
mod trace;
mod trustee;
mod unimplemented;

#[cfg(target_arch = "x86")]
use ntrt as _;

/// The C runtime's marker that floating point is used (the linker wants
/// it once core's float code is linked in). On x86, ntrt's.
#[cfg(not(target_arch = "x86"))]
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

/// Frees local memory (LocalAlloc).
fn local_free(p: *mut c_void) {
    // SAFETY: memory from LocalAlloc (or null).
    unsafe { LocalFree(p) };
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "bcryptprimitives", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "bcryptprimitives", kind = "raw-dylib"))]
unsafe extern "system" {
    fn ProcessPrng(data: *mut u8, length: usize) -> i32;
}

const ERROR_NOT_SUPPORTED: u32 = 50;

fn missing(function: &[u8]) {
    missing_detail(function, 0);
}

/// `missing`, with a detail (the value that was not supported).
fn missing_detail(function: &[u8], detail: u64) {
    // SAFETY: a valid buffer.
    unsafe { GalaRecordMissing(function.as_ptr(), function.len(), 2, detail) };
}

/// A row saying a program got this far: an answer gala gave, which the
/// caller cannot tell from a measurement (`etw`).
pub(crate) fn reached(what: &[u8], detail: u64) {
    // SAFETY: a valid buffer; "reached" (9).
    unsafe { GalaRecordMissing(what.as_ptr(), what.len(), 9, detail) };
}

/// RegisterEventSourceA: no event log yet (NULL, ERROR_NOT_SUPPORTED).
#[unsafe(no_mangle)]
pub extern "system" fn RegisterEventSourceA(_server: *const u8, _source: *const u8) -> usize {
    missing(b"advapi32.dll!RegisterEventSourceA");
    // SAFETY: plain call.
    unsafe { SetLastError(ERROR_NOT_SUPPORTED) };
    0
}

#[unsafe(no_mangle)]
pub extern "system" fn ReportEventA(
    _log: usize,
    _kind: u16,
    _category: u16,
    _id: u32,
    _sid: *mut c_void,
    _strings: u16,
    _size: u32,
    _text: *const *const u8,
    _data: *mut c_void,
) -> i32 {
    missing(b"advapi32.dll!ReportEventA");
    // SAFETY: plain call.
    unsafe { SetLastError(ERROR_NOT_SUPPORTED) };
    0
}

#[unsafe(no_mangle)]
pub extern "system" fn DeregisterEventSource(_log: usize) -> i32 {
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn RegisterEventSourceW(_server: *const u16, _source: *const u16) -> usize {
    missing(b"advapi32.dll!RegisterEventSourceW");
    fail(ERROR_NOT_SUPPORTED, 0)
}

#[unsafe(no_mangle)]
pub extern "system" fn ReportEventW(
    _log: usize,
    _kind: u16,
    _category: u16,
    _id: u32,
    _sid: *mut c_void,
    _strings: u16,
    _size: u32,
    _text: *const *const u16,
    _data: *mut c_void,
) -> i32 {
    missing(b"advapi32.dll!ReportEventW");
    fail(ERROR_NOT_SUPPORTED, 0)
}

fn fail<T>(error: u32, value: T) -> T {
    // SAFETY: plain call.
    unsafe { SetLastError(error) };
    value
}

// ---- CryptoAPI ----

const CRYPT_VERIFYCONTEXT: u32 = 0xf000_0000;
/// The one provider handle gala hands out (a verify context: no keys).
const PROVIDER: usize = 0x6761_6c61; // "gala"
const NTE_BAD_KEYSET: u32 = 0x8009_0016;
const NTE_BAD_UID: u32 = 0x8009_0001;
const ERROR_NO_MORE_ITEMS: u32 = 259;

/// CryptAcquireContextW: a CRYPT_VERIFYCONTEXT provider (random numbers);
/// key containers are not supported (NTE_BAD_KEYSET, reported).
#[unsafe(no_mangle)]
pub extern "system" fn CryptAcquireContextW(
    provider: *mut usize,
    container: *const u16,
    _name: *const u16,
    _kind: u32,
    flags: u32,
) -> i32 {
    if flags & CRYPT_VERIFYCONTEXT == 0 || !container.is_null() {
        missing(b"advapi32.dll!CryptAcquireContextW(key container)");
        return fail(NTE_BAD_KEYSET, 0);
    }
    if provider.is_null() {
        return fail(87, 0);
    }
    // SAFETY: the caller's output pointer.
    unsafe { *provider = PROVIDER };
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn CryptReleaseContext(provider: usize, _flags: u32) -> i32 {
    if provider == PROVIDER { 1 } else { fail(NTE_BAD_UID, 0) }
}

/// CryptGenRandom: from ProcessPrng (RDRAND/RDSEED), which never fails.
#[unsafe(no_mangle)]
pub extern "system" fn CryptGenRandom(provider: usize, length: u32, buffer: *mut u8) -> i32 {
    if provider != PROVIDER {
        return fail(NTE_BAD_UID, 0);
    }
    // SAFETY: the caller's buffer of `length` bytes.
    unsafe { ProcessPrng(buffer, length as usize) };
    1
}

/// CryptEnumProvidersW: gala lists no named providers.
#[unsafe(no_mangle)]
pub extern "system" fn CryptEnumProvidersW(
    _index: u32,
    _reserved: *mut u32,
    _flags: u32,
    _kind: *mut u32,
    _name: *mut u16,
    _size: *mut u32,
) -> i32 {
    fail(ERROR_NO_MORE_ITEMS, 0)
}

/// The rest of the CryptoAPI (keys, hashes, signatures): not yet.
macro_rules! not_yet {
    ($($name:ident($($arg:ident: $ty:ty),*);)*) => {$(
        #[unsafe(no_mangle)]
        pub extern "system" fn $name($($arg: $ty),*) -> i32 {
            $(let _ = $arg;)*
            missing(concat!("advapi32.dll!", stringify!($name)).as_bytes());
            fail(NTE_BAD_UID, 0)
        }
    )*};
}

not_yet! {
    CryptCreateHash(provider: usize, algorithm: u32, key: usize, flags: u32, hash: *mut usize);
    CryptDestroyHash(hash: usize);
    CryptSetHashParam(hash: usize, param: u32, data: *const u8, flags: u32);
    CryptSignHashW(hash: usize, key_spec: u32, description: *const u16, flags: u32, signature: *mut u8, length: *mut u32);
    CryptDecrypt(key: usize, hash: usize, last: i32, flags: u32, data: *mut u8, length: *mut u32);
    CryptDestroyKey(key: usize);
    CryptExportKey(key: usize, export: usize, kind: u32, flags: u32, data: *mut u8, length: *mut u32);
    CryptGetProvParam(provider: usize, param: u32, data: *mut u8, length: *mut u32, flags: u32);
    CryptGetUserKey(provider: usize, key_spec: u32, key: *mut usize);
    CryptGenKey(provider: usize, algorithm: u32, flags: u32, key: *mut usize);
    CryptDeriveKey(
        provider: usize,
        algorithm: u32,
        hash: usize,
        flags: u32,
        key: *mut usize
    );
    CryptGetKeyParam(key: usize, param: u32, data: *mut u8, length: *mut u32, flags: u32);
    CryptSetKeyParam(key: usize, param: u32, data: *const u8, flags: u32);
    CryptVerifySignatureW(
        hash: usize,
        signature: *const u8,
        length: u32,
        key: usize,
        description: *const u16,
        flags: u32
    );
}

// ---- The event log read, traces, EFS and IsTextUnicode -------------

const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_FILE_NOT_FOUND: u32 = 2;

/// OpenEventLogW(lpUNCServerName, lpSourceName): gala keeps no event
/// log in either direction -- RegisterEventSourceW says so for the
/// writing side -- so there is none to open and no handle to give.
/// Windows opens one (its Application log stands in for a source
/// nothing registered, measured), which is a log gala does not have;
/// a program that checks is told so rather than handed a handle that
/// reads nothing.
#[unsafe(no_mangle)]
pub extern "system" fn OpenEventLogW(_server: *const u16, _source: *const u16) -> usize {
    missing(b"advapi32.dll!OpenEventLogW");
    fail(ERROR_NOT_SUPPORTED, 0)
}

/// OpenEventLogA: OpenEventLogW's answer; neither name opens anything.
#[unsafe(no_mangle)]
pub extern "system" fn OpenEventLogA(_server: *const u8, _source: *const u8) -> usize {
    missing(b"advapi32.dll!OpenEventLogA");
    fail(ERROR_NOT_SUPPORTED, 0)
}

/// ReadEventLogW(hEventLog, dwReadFlags, dwRecordOffset, lpBuffer,
/// nNumberOfBytesToRead, *pnBytesRead, *pnMinNumberOfBytesNeeded): no
/// handle of gala's opens a log, so every handle given here is one gala
/// never handed out.
#[unsafe(no_mangle)]
pub extern "system" fn ReadEventLogW(
    _log: usize,
    _flags: u32,
    _offset: u32,
    _buffer: *mut u8,
    _size: u32,
    _read: *mut u32,
    _needed: *mut u32,
) -> i32 {
    missing(b"advapi32.dll!ReadEventLogW");
    fail(ERROR_INVALID_HANDLE, 0)
}

/// ReadEventLogA: ReadEventLogW's answer.
#[unsafe(no_mangle)]
pub extern "system" fn ReadEventLogA(
    _log: usize,
    _flags: u32,
    _offset: u32,
    _buffer: *mut u8,
    _size: u32,
    _read: *mut u32,
    _needed: *mut u32,
) -> i32 {
    missing(b"advapi32.dll!ReadEventLogA");
    fail(ERROR_INVALID_HANDLE, 0)
}

/// CloseEventLog(hEventLog): nothing opened one. Windows answers FALSE
/// for a handle that is not a log and leaves the last error alone
/// (measured with NULL), which is what this does for every handle,
/// since gala hands none out.
#[unsafe(no_mangle)]
pub extern "system" fn CloseEventLog(_log: usize) -> i32 {
    missing(b"advapi32.dll!CloseEventLog");
    0
}

/// CloseTrace(TraceHandle): gala consumes no trace session, so no
/// handle here is one of its own -- ERROR_INVALID_HANDLE, which is what
/// Windows answers for a handle nothing opened (measured).
#[unsafe(no_mangle)]
pub extern "system" fn CloseTrace(_trace: u64) -> u32 {
    missing(b"advapi32.dll!CloseTrace");
    ERROR_INVALID_HANDLE
}

/// DecryptFileW(lpFileName, dwReserved): gala has no encrypting file
/// system, so no file of its own is encrypted and there is nothing to
/// decrypt. Windows answers TRUE for a file that is not encrypted
/// (measured) -- the call is a no-op there too -- and FALSE for one
/// that is not there, so that is what gala answers: the file is looked
/// up, and the answer is the truth about it rather than a stand-in.
#[unsafe(no_mangle)]
pub extern "system" fn DecryptFileW(name: *const u16, _reserved: u32) -> i32 {
    reached(b"advapi32.dll!DecryptFileW(nothing is encrypted)", 0);
    // SAFETY: the caller's file name.
    if unsafe { GetFileAttributesW(name) } == u32::MAX {
        return fail(ERROR_FILE_NOT_FOUND, 0);
    }
    1
}

const IS_TEXT_UNICODE_ASCII16: u32 = 0x0001;
const IS_TEXT_UNICODE_STATISTICS: u32 = 0x0002;
const IS_TEXT_UNICODE_CONTROLS: u32 = 0x0004;
const IS_TEXT_UNICODE_SIGNATURE: u32 = 0x0008;
const IS_TEXT_UNICODE_REVERSE_ASCII16: u32 = 0x0010;
const IS_TEXT_UNICODE_REVERSE_STATISTICS: u32 = 0x0020;
const IS_TEXT_UNICODE_REVERSE_CONTROLS: u32 = 0x0040;
const IS_TEXT_UNICODE_REVERSE_SIGNATURE: u32 = 0x0080;
const IS_TEXT_UNICODE_ILLEGAL_CHARS: u32 = 0x0100;
const IS_TEXT_UNICODE_ODD_LENGTH: u32 = 0x0200;
const IS_TEXT_UNICODE_NULL_BYTES: u32 = 0x1000;
/// The tests whose answer is written down: a byte order mark either way
/// round, an odd number of bytes, characters that are not text, and NUL
/// bytes. The statistical ones (ASCII16, STATISTICS, CONTROLS and their
/// reverses) are described as "statistical analysis" and nothing more,
/// so gala does not run them: it records that they were asked for and
/// leaves their bits clear (ROADMAP).
const TESTS_WRITTEN_DOWN: u32 = IS_TEXT_UNICODE_SIGNATURE
    | IS_TEXT_UNICODE_REVERSE_SIGNATURE
    | IS_TEXT_UNICODE_ILLEGAL_CHARS
    | IS_TEXT_UNICODE_ODD_LENGTH
    | IS_TEXT_UNICODE_NULL_BYTES;
const TESTS_GUESSED_AT: u32 = IS_TEXT_UNICODE_ASCII16
    | IS_TEXT_UNICODE_STATISTICS
    | IS_TEXT_UNICODE_CONTROLS
    | IS_TEXT_UNICODE_REVERSE_ASCII16
    | IS_TEXT_UNICODE_REVERSE_STATISTICS
    | IS_TEXT_UNICODE_REVERSE_CONTROLS;
/// The tests that say the text is *not* Unicode when they find what
/// they look for: an odd length and characters that are not text.
const TESTS_AGAINST: u32 = IS_TEXT_UNICODE_ILLEGAL_CHARS | IS_TEXT_UNICODE_ODD_LENGTH;

/// IsTextUnicode(lpv, iSize, lpiResult): does this run of bytes look
/// like UTF-16? The tests asked for are run (every one, where no flags
/// are given), those that find what they look for are left in
/// `lpiResult`, and the answer is TRUE when one of them says Unicode
/// and none of them says otherwise -- all as documented, and as
/// Windows answers for text wide and narrow, for a byte order mark,
/// for an odd number of bytes and for nothing at all (measured).
///
/// A NULL buffer is read, as Windows reads it (it faults there, and so
/// does this), since the documentation gives no answer for one and
/// gala does not invent a kinder one.
#[unsafe(no_mangle)]
pub extern "system" fn IsTextUnicode(buffer: *const u8, size: i32, result: *mut u32) -> i32 {
    // SAFETY: the caller's flags, if it gave any.
    let asked = if result.is_null() { u32::MAX } else { unsafe { *result } };
    if asked & TESTS_GUESSED_AT != 0 {
        missing_detail(
            b"advapi32.dll!IsTextUnicode(the statistical tests)",
            u64::from(asked & TESTS_GUESSED_AT),
        );
    }
    let asked = asked & TESTS_WRITTEN_DOWN;
    let size = if size < 0 { 0 } else { size as usize };
    let mut found = 0;
    if size % 2 != 0 {
        found |= IS_TEXT_UNICODE_ODD_LENGTH;
    }
    let units = size / 2;
    let mut nul_byte = false;
    let mut illegal = false;
    for i in 0..units {
        // SAFETY: the caller said there are `size` bytes.
        let unit = unsafe { buffer.add(i * 2).cast::<u16>().read_unaligned() };
        if i == 0 && unit == 0xfeff {
            found |= IS_TEXT_UNICODE_SIGNATURE;
            continue;
        }
        if i == 0 && unit == 0xfffe {
            found |= IS_TEXT_UNICODE_REVERSE_SIGNATURE;
            continue;
        }
        if unit == 0xffff || unit == 0xfffe || (0xdc00..0xe000).contains(&unit) {
            illegal = true;
        }
        if unit < 0x100 && unit != 0 {
            nul_byte = true;
        }
    }
    if nul_byte {
        found |= IS_TEXT_UNICODE_NULL_BYTES;
    }
    if illegal {
        found |= IS_TEXT_UNICODE_ILLEGAL_CHARS;
    }
    let found = found & asked;
    if !result.is_null() {
        // SAFETY: the caller's output.
        unsafe { *result = found };
    }
    i32::from(units != 0 && found & TESTS_AGAINST == 0 && found != 0)
}

// ---- Security and users (busybox-w32 imports these) ----

/// SystemFunction036 (RtlGenRandom): random bytes from ProcessPrng.
#[unsafe(no_mangle)]
pub extern "system" fn SystemFunction036(buffer: *mut u8, length: u32) -> u8 {
    // SAFETY: the caller's buffer of `length` bytes.
    unsafe { ProcessPrng(buffer, length as usize) };
    1
}

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
/// GetUserNameA(lpBuffer, *pcbBuffer): GetUserNameW's name (ASCII
/// names: gala's accounts are); the size includes the NUL.
#[unsafe(no_mangle)]
pub extern "system" fn GetUserNameA(buffer: *mut u8, size: *mut u32) -> i32 {
    if size.is_null() {
        return fail(87, 0);
    }
    let (mut name, mut domain) = ([0u16; 256], [0u16; 64]);
    let Some((len, _)) = security::current_user(&mut name, &mut domain) else { return 0 };
    let needed = len as u32 + 1;
    // SAFETY: the caller's size and buffer of *size bytes.
    unsafe {
        if buffer.is_null() || *size < needed {
            *size = needed;
            return fail(ERROR_INSUFFICIENT_BUFFER, 0);
        }
        for (i, &c) in name[..len].iter().enumerate() {
            *buffer.add(i) = if c < 128 { c as u8 } else { b'?' };
        }
        *buffer.add(len) = 0;
        *size = needed;
    }
    1
}

/// EqualSid: same revision, authority and sub-authorities (a SID is 8
/// bytes plus 4 per sub-authority, their count at offset 1).
#[unsafe(no_mangle)]
pub extern "system" fn EqualSid(a: *const u8, b: *const u8) -> i32 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    // SAFETY: the caller's SIDs; their length comes from their header.
    unsafe {
        let len = 8 + 4 * usize::from(*a.add(1));
        if *a.add(1) != *b.add(1) {
            return 0;
        }
        i32::from((0..len).all(|i| *a.add(i) == *b.add(i)))
    }
}

/// Setting token information and access checks: not yet (docs/SECURITY.md S2, S3);
/// each fails with ERROR_NOT_SUPPORTED and is recorded.
macro_rules! no_security {
    ($($name:ident($($arg:ident: $ty:ty),*);)*) => {$(
        #[unsafe(no_mangle)]
        pub extern "system" fn $name($($arg: $ty),*) -> i32 {
            $(let _ = $arg;)*
            missing(concat!("advapi32.dll!", stringify!($name)).as_bytes());
            fail(ERROR_NOT_SUPPORTED, 0)
        }
    )*};
}

no_security! {
    AccessCheck(descriptor: *const u8, token: usize, access: u32, mapping: *const u8, privileges: *mut u8, length: *mut u32, granted: *mut u32, status: *mut i32);
}

/// DllMain (the entry point our link flags name).
#[unsafe(no_mangle)]
pub extern "system" fn mainCRTStartup(_instance: usize, _reason: u32, _reserved: usize) -> i32 {
    1
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
