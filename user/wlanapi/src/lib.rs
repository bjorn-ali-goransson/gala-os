//! gala's wlanapi.dll: the Native Wifi client API (wlanapi.h) over the
//! kernel's wireless interfaces, `\Device\GalaWlan` (kernel/src/nt/wlan;
//! docs/ARCHITECTURE.md, "Wireless interfaces and wlanapi"). Windows'
//! wlanapi is a client of the WLAN service over an undocumented RPC
//! interface; gala's is a client of that device, whose answers are already
//! the structures wlanapi.h documents (they hold no pointers), so this DLL
//! checks parameters as Microsoft documents them, keeps the client handles
//! and runs the notification callbacks.
//!
//! - A client handle (WlanOpenHandle) is one open of the device, a session
//!   of the kernel's; its value is a small number counted up from 1 and
//!   never reused in the process (Windows gave 2 to the second handle a
//!   program opened, measured), so a stale handle is ERROR_INVALID_HANDLE.
//! - Each list or query the kernel answers is copied into memory from
//!   WlanAllocateMemory, which WlanFreeMemory frees (the process heap).
//! - WlanRegisterNotification starts, per handle, one thread that waits in
//!   the device for the next notification and calls the client's callback
//!   with it (as Windows' callbacks come on a thread of wlanapi's); a
//!   registration for no source, and WlanCloseHandle, let it go and wait
//!   for it to end, so no callback runs after either returns (Microsoft
//!   documents both waits).
//! - The kernel's statuses become wlanapi's errors: no such interface
//!   ERROR_NOT_FOUND and an opcode with no answer ERROR_NOT_SUPPORTED (as
//!   Windows answers, measured by `wlan_test`), no connection
//!   ERROR_INVALID_STATE, a full kernel ERROR_NOT_ENOUGH_MEMORY.
//!
//! - Connecting (WlanConnect, WlanDisconnect) and the profiles
//!   (WlanGetProfile, WlanSetProfile, WlanDeleteProfile,
//!   WlanSetProfileList) pass the caller's strings to the device; the
//!   kernel parses and keeps the XML, seals the keys and decides who sees
//!   one in plaintext. Buffers that may hold a key are wiped before they
//!   are freed.
//!
//! What is not here yet (the discovery connection modes, settings,
//! filters, user data) is exported as a stub that records itself in the
//! ledger (`unimplemented.rs`).

#![no_std]
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

#[cfg(target_arch = "x86")]
use ntrt as _;

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

mod unimplemented;

#[cfg(not(target_arch = "x86"))]
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn strlen(s: *const u8) -> usize;
    // MSVC-target unwind tables reference it (gala's ntdll provides it).
    fn __CxxFrameHandler3();
    // The stack probe for frames over a page (ntdll exports it).
    fn __chkstk();
}

/// MSVC-target codegen references this marker symbol directly, so it cannot
/// come from an import. (It becomes a harmless extra data export.)
#[cfg(not(target_arch = "x86"))]
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtCreateFile(
        handle: *mut usize,
        access: u32,
        attributes: *const ObjectAttributes,
        iosb: *mut [usize; 2],
        allocation: *const i64,
        file_attributes: u32,
        share: u32,
        disposition: u32,
        options: u32,
        ea: *const u8,
        ea_length: u32,
    ) -> u32;
    fn NtDeviceIoControlFile(
        handle: usize,
        event: usize,
        apc: usize,
        apc_context: usize,
        iosb: *mut [usize; 2],
        code: u32,
        input: *const u8,
        input_length: u32,
        output: *mut u8,
        output_length: u32,
    ) -> u32;
    fn NtClose(handle: usize) -> u32;
    fn RtlNtStatusToDosError(status: u32) -> u32;
    fn GalaRecordMissing(name: *const u8, length: usize, what: u32, detail: u64) -> u32;
    fn RtlAcquireSRWLockExclusive(lock: *mut usize);
    fn RtlReleaseSRWLockExclusive(lock: *mut usize);
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetProcessHeap() -> usize;
    fn HeapAlloc(heap: usize, flags: u32, bytes: usize) -> *mut c_void;
    fn HeapFree(heap: usize, flags: u32, p: *mut c_void) -> i32;
    fn CreateThread(
        attributes: *mut c_void,
        stack: usize,
        start: unsafe extern "system" fn(*mut c_void) -> u32,
        parameter: *mut c_void,
        flags: u32,
        id: *mut u32,
    ) -> usize;
    fn WaitForSingleObject(h: usize, ms: u32) -> u32;
    fn CloseHandle(h: usize) -> i32;
    fn SetLastError(e: u32);
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: usize,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: usize,
    security_quality_of_service: usize,
}

// winerror.h.
const NO_ERROR: u32 = 0;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_NOT_SUPPORTED: u32 = 50;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
const ERROR_NOT_FOUND: u32 = 1168;
const ERROR_REMOTE_SESSION_LIMIT_EXCEEDED: u32 = 1220;
const ERROR_INVALID_STATE: u32 = 5023;
const ERROR_BAD_PROFILE: u32 = 1206;

// wlanapi.h.
const WLAN_PROFILE_GET_PLAINTEXT_KEY: u32 = 4;
const WLAN_CONNECTION_MODE_PROFILE: u32 = 0;
const WLAN_CONNECTION_MODE_TEMPORARY_PROFILE: u32 = 1;
const WLAN_CONNECTION_MODE_DISCOVERY_SECURE: u32 = 2;
const WLAN_CONNECTION_MODE_DISCOVERY_UNSECURE: u32 = 3;
const WLAN_REASON_CODE_INVALID_PROFILE_SCHEMA: u32 = 0x0008_0001;

// ntstatus.h.
const STATUS_INVALID_HANDLE: u32 = 0xc000_0008;
const STATUS_THREAD_IS_TERMINATING: u32 = 0xc000_004b;
const STATUS_CANCELLED: u32 = 0xc000_0120;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_NO_MEMORY: u32 = 0xc000_0017;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;
const STATUS_NOT_SUPPORTED: u32 = 0xc000_00bb;
const STATUS_INVALID_DEVICE_STATE: u32 = 0xc000_0184;
const STATUS_NOT_FOUND: u32 = 0xc000_0225;

const WLAN_NOTIFICATION_SOURCE_NONE: u32 = 0;
const WLAN_NOTIFICATION_SOURCE_ALL: u32 = 0xffff;

/// The device's requests (kernel/src/nt/wlan: FILE_DEVICE_NETWORK,
/// functions 0x800 and up, METHOD_BUFFERED).
const fn ioctl(function: u32) -> u32 {
    (0x12 << 16) | (function << 2)
}
const IOCTL_ENUM_INTERFACES: u32 = ioctl(0x800);
const IOCTL_QUERY: u32 = ioctl(0x801);
const IOCTL_SCAN: u32 = ioctl(0x802);
const IOCTL_AVAILABLE: u32 = ioctl(0x803);
const IOCTL_BSS_LIST: u32 = ioctl(0x804);
const IOCTL_PROFILES: u32 = ioctl(0x805);
const IOCTL_REGISTER: u32 = ioctl(0x806);
const IOCTL_WAIT: u32 = ioctl(0x807);
const IOCTL_CONNECT: u32 = ioctl(0x808);
const IOCTL_DISCONNECT: u32 = ioctl(0x809);
const IOCTL_GET_PROFILE: u32 = ioctl(0x80a);
const IOCTL_SET_PROFILE: u32 = ioctl(0x80b);
const IOCTL_DELETE_PROFILE: u32 = ioctl(0x80c);
const IOCTL_SET_PROFILE_LIST: u32 = ioctl(0x80d);
const IOCTL_TRIAL: u32 = ioctl(0x80e);
const IOCTL_TRIAL_STATUS: u32 = ioctl(0x80f);
/// IOCTL_TRIAL_STATUS's answer (the kernel's TRIAL_STATUS).
pub const TRIAL_STATUS: usize = 32;

/// IOCTL_WAIT's answer: source, code, GUID, data size, then up to 572
/// bytes of data (WLAN_CONNECTION_NOTIFICATION_DATA's size).
const NOTE_LEN: usize = 600;

/// The longest profile XML the device takes, in UTF-16 units (the
/// kernel's XML_MAX).
const XML_MAX: usize = 32 * 1024;
/// The desired BSSIDs WlanConnect passes on (the kernel's CONNECT_BSSIDS).
const CONNECT_BSSIDS: usize = 16;
/// A profile name's longest length, in characters (WLAN_MAX_NAME_LENGTH
/// less the NUL).
const NAME_MAX: usize = 255;

/// Client handles a process may hold at once (more is
/// ERROR_REMOTE_SESSION_LIMIT_EXCEEDED, "too many handles").
const CLIENTS: usize = 64;

/// The longest answer asked for before giving up (lists grow with the
/// networks in range; the kernel's are a few KiB).
const ANSWER_MAX: usize = 1 << 20;

type Guid = [u8; 16];
type Callback = unsafe extern "system" fn(*const NotificationData, *mut c_void);

/// WLAN_NOTIFICATION_DATA (L2_NOTIFICATION_DATA).
#[repr(C)]
pub struct NotificationData {
    source: u32,
    code: u32,
    guid: Guid,
    data_size: u32,
    data: *mut c_void,
}

/// One registration's callback, and the thread that calls it. Lives on
/// the heap from the first registration of a handle until the thread has
/// ended.
struct Notifier {
    file: usize,
    callback: AtomicUsize,
    context: AtomicUsize,
    thread: usize,
}

#[derive(Clone, Copy)]
struct Client {
    /// The handle's value (0: a free slot).
    handle: u32,
    /// The device file.
    file: usize,
    notifier: *mut Notifier,
}

const FREE: Client = Client { handle: 0, file: 0, notifier: core::ptr::null_mut() };

/// The handles, behind an SRW lock.
struct Clients {
    lock: UnsafeCell<usize>,
    slots: UnsafeCell<[Client; CLIENTS]>,
}

// SAFETY: `slots` is only touched with `lock` held (`with`).
unsafe impl Sync for Clients {}

static TABLE: Clients =
    Clients { lock: UnsafeCell::new(0), slots: UnsafeCell::new([FREE; CLIENTS]) };

/// Handle values issued so far.
static ISSUED: AtomicU32 = AtomicU32::new(0);

fn with<R>(f: impl FnOnce(&mut [Client; CLIENTS]) -> R) -> R {
    // SAFETY: the lock word is ours; the slots are touched only inside.
    unsafe {
        RtlAcquireSRWLockExclusive(TABLE.lock.get());
        let r = f(&mut *TABLE.slots.get());
        RtlReleaseSRWLockExclusive(TABLE.lock.get());
        r
    }
}

/// The slot of handle `h`: ERROR_INVALID_PARAMETER for NULL,
/// ERROR_INVALID_HANDLE for one this process does not hold.
fn client(h: usize) -> Result<Client, u32> {
    if h == 0 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    with(|slots| slots.iter().find(|c| c.handle != 0 && c.handle as usize == h).copied())
        .ok_or(ERROR_INVALID_HANDLE)
}

/// A kernel status as wlanapi's error (the module comment).
fn error(status: u32) -> u32 {
    match status {
        0 => NO_ERROR,
        STATUS_NOT_FOUND => ERROR_NOT_FOUND,
        STATUS_NOT_SUPPORTED => ERROR_NOT_SUPPORTED,
        STATUS_INVALID_DEVICE_STATE => ERROR_INVALID_STATE,
        STATUS_INVALID_PARAMETER => ERROR_INVALID_PARAMETER,
        STATUS_INVALID_HANDLE => ERROR_INVALID_HANDLE,
        STATUS_NO_MEMORY | STATUS_INSUFFICIENT_RESOURCES => ERROR_NOT_ENOUGH_MEMORY,
        // SAFETY: a plain call.
        s => unsafe { RtlNtStatusToDosError(s) },
    }
}

/// One request: Ok(the bytes written into `out`) or the NTSTATUS.
fn control(file: usize, code: u32, input: &[u8], out: &mut [u8]) -> Result<usize, u32> {
    let mut iosb = [0usize; 2];
    // SAFETY: our buffers and IO_STATUS_BLOCK; the device answers before
    // the call returns.
    let status = unsafe {
        NtDeviceIoControlFile(
            file,
            0,
            0,
            0,
            &mut iosb,
            code,
            input.as_ptr(),
            input.len() as u32,
            out.as_mut_ptr(),
            out.len() as u32,
        )
    };
    if status != 0 { Err(status) } else { Ok(iosb[1]) }
}

/// Reports a gap to the ledger ("not implemented", 2: the caller is told).
fn missing(what: &[u8], detail: u64) {
    // SAFETY: gala's ledger service reads `what` (ASCII, its length).
    unsafe { GalaRecordMissing(what.as_ptr(), what.len(), 2, detail) };
}

/// The length of a NUL-terminated wide string, up to `max` units (None
/// past it).
fn wide_len(s: *const u16, max: usize) -> Option<usize> {
    let mut n = 0;
    // SAFETY: the caller's string, read up to its NUL.
    while unsafe { s.add(n).read_unaligned() } != 0 {
        n += 1;
        if n > max {
            return None;
        }
    }
    Some(n)
}

/// A request's input on the heap (profiles' XML is up to 64 KiB):
/// `fill` writes it; freed when dropped.
struct Input {
    p: *mut u8,
    len: usize,
}

impl Input {
    fn new(len: usize) -> Result<Input, u32> {
        let p = heap_alloc(len);
        if p.is_null() {
            return Err(ERROR_NOT_ENOUGH_MEMORY);
        }
        // SAFETY: `len` bytes just allocated.
        unsafe { core::ptr::write_bytes(p, 0, len) };
        Ok(Input { p, len })
    }

    fn bytes(&mut self) -> &mut [u8] {
        // SAFETY: `len` bytes of ours.
        unsafe { core::slice::from_raw_parts_mut(self.p, self.len) }
    }

    fn put32(&mut self, at: usize, v: u32) {
        self.bytes()[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// {count, units} of a wide string of `n` units at `at`; the next
    /// offset.
    fn put_wide(&mut self, at: usize, s: *const u16, n: usize) -> usize {
        self.put32(at, n as u32);
        // SAFETY: the caller's `n` units, `2n` bytes of ours at at + 4.
        unsafe { core::ptr::copy_nonoverlapping(s.cast::<u8>(), self.p.add(at + 4), 2 * n) };
        at + 4 + 2 * n
    }
}

impl Drop for Input {
    fn drop(&mut self) {
        // A temporary profile's XML may hold a pass-phrase.
        wipe(self.p, self.len);
        heap_free(self.p);
    }
}

/// Clears memory that held a key, with writes the compiler keeps.
fn wipe(p: *mut u8, len: usize) {
    for i in 0..len {
        // SAFETY: `len` bytes of ours at `p`.
        unsafe { p.add(i).write_volatile(0) };
    }
}

fn heap_alloc(bytes: usize) -> *mut u8 {
    // SAFETY: the process heap.
    unsafe { HeapAlloc(GetProcessHeap(), 0, bytes.max(1)).cast() }
}

fn heap_free(p: *mut u8) {
    if !p.is_null() {
        // SAFETY: memory from heap_alloc.
        unsafe { HeapFree(GetProcessHeap(), 0, p.cast()) };
    }
}

/// A request whose answer is a list or a value of any size, into memory
/// WlanFreeMemory frees: Ok((memory, size)) or wlanapi's error.
fn answer(file: usize, code: u32, input: &[u8]) -> Result<(*mut u8, usize), u32> {
    let mut room = 4096;
    loop {
        let p = heap_alloc(room);
        if p.is_null() {
            return Err(ERROR_NOT_ENOUGH_MEMORY);
        }
        // SAFETY: `room` bytes just allocated.
        let out = unsafe { core::slice::from_raw_parts_mut(p, room) };
        match control(file, code, input, out) {
            Ok(n) => return Ok((p, n)),
            Err(STATUS_BUFFER_TOO_SMALL) if room < ANSWER_MAX => {
                heap_free(p);
                room *= 4;
            }
            Err(status) => {
                heap_free(p);
                return Err(error(status));
            }
        }
    }
}

/// `*out = p` for an answer, or the error: the function's return value.
fn give(result: Result<(*mut u8, usize), u32>, out: *mut *mut c_void) -> u32 {
    match result {
        Ok((p, _)) => {
            // SAFETY: the caller's out pointer, checked not NULL.
            unsafe { *out = p.cast() };
            NO_ERROR
        }
        Err(e) => e,
    }
}

fn guid_bytes(g: *const Guid) -> Guid {
    // SAFETY: the caller's GUID, checked not NULL.
    unsafe { g.read_unaligned() }
}

/// Opens `\Device\GalaWlan`.
fn open_device() -> Result<usize, u32> {
    let mut path = [0u16; 16];
    for (i, c) in "\\Device\\GalaWlan".encode_utf16().enumerate() {
        path[i] = c;
    }
    let name = UnicodeString { length: 32, maximum_length: 32, buffer: path.as_ptr() };
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: 0,
        object_name: &name,
        attributes: 0x40, // OBJ_CASE_INSENSITIVE
        security_descriptor: 0,
        security_quality_of_service: 0,
    };
    let (mut handle, mut iosb) = (0usize, [0usize; 2]);
    // SAFETY: valid pointers to the structures above. Not a synchronous
    // file: the notification thread waits in one request while the
    // client's own requests go on.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            0xc000_0000, // GENERIC_READ | GENERIC_WRITE
            &attributes,
            &mut iosb,
            core::ptr::null(),
            0,
            3, // FILE_SHARE_READ | FILE_SHARE_WRITE
            1, // FILE_OPEN
            0,
            core::ptr::null(),
            0,
        )
    };
    if status != 0 { Err(status) } else { Ok(handle) }
}

/// WlanOpenHandle(dwClientVersion, pReserved, pdwNegotiatedVersion,
/// phClientHandle): versions 1 (Windows XP SP3's) and 2 (Vista's) are
/// served as themselves; any other is ERROR_NOT_SUPPORTED with the
/// negotiated version left alone (measured: 0 and 3).
#[unsafe(no_mangle)]
pub extern "system" fn WlanOpenHandle(
    version: u32,
    reserved: *mut c_void,
    negotiated: *mut u32,
    handle: *mut usize,
) -> u32 {
    if !reserved.is_null() || negotiated.is_null() || handle.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    if version != 1 && version != 2 {
        return ERROR_NOT_SUPPORTED;
    }
    let Ok(file) = open_device() else { return ERROR_SERVICE_NOT_ACTIVE };
    let value = ISSUED.fetch_add(1, Ordering::SeqCst) + 1;
    let placed = with(|slots| {
        let slot = slots.iter_mut().find(|c| c.handle == 0)?;
        *slot = Client { handle: value, file, notifier: core::ptr::null_mut() };
        Some(())
    });
    if placed.is_none() {
        // SAFETY: the file opened above.
        unsafe { NtClose(file) };
        return ERROR_REMOTE_SESSION_LIMIT_EXCEEDED;
    }
    // SAFETY: the caller's outputs, checked not NULL.
    unsafe {
        *negotiated = version;
        *handle = value as usize;
    }
    NO_ERROR
}

/// Waits for a handle's notification thread to end, which it does once
/// the session is registered for no source (the caller has done that),
/// and frees its notifier.
fn stop_notifier(n: *mut Notifier) {
    if n.is_null() {
        return;
    }
    // SAFETY: the notifier this handle owns; its thread ends once the
    // registration for no source lets its wait go.
    unsafe {
        WaitForSingleObject((*n).thread, u32::MAX);
        CloseHandle((*n).thread);
    }
    heap_free(n.cast());
}

/// WlanCloseHandle(hClientHandle, pReserved): the notifications stopped
/// (a callback in progress finished first), then the session closed.
#[unsafe(no_mangle)]
pub extern "system" fn WlanCloseHandle(h: usize, reserved: *mut c_void) -> u32 {
    if h == 0 || !reserved.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let taken = with(|slots| {
        let slot = slots.iter_mut().find(|c| c.handle != 0 && c.handle as usize == h)?;
        let c = *slot;
        *slot = FREE;
        Some(c)
    });
    let Some(c) = taken else { return ERROR_INVALID_HANDLE };
    if !c.notifier.is_null() {
        let none = WLAN_NOTIFICATION_SOURCE_NONE.to_le_bytes();
        let _ = control(c.file, IOCTL_REGISTER, &none, &mut [0u8; 4]);
        stop_notifier(c.notifier);
    }
    // SAFETY: the session's file, no longer reachable through the table.
    unsafe { NtClose(c.file) };
    NO_ERROR
}

/// WlanEnumInterfaces(hClientHandle, pReserved, ppInterfaceList).
#[unsafe(no_mangle)]
pub extern "system" fn WlanEnumInterfaces(
    h: usize,
    reserved: *mut c_void,
    list: *mut *mut c_void,
) -> u32 {
    if !reserved.is_null() || list.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let c = match client(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    give(answer(c.file, IOCTL_ENUM_INTERFACES, &[]), list)
}

/// The {GUID, value} input most requests take.
fn guid_input(g: *const Guid, value: u32) -> [u8; 20] {
    let mut input = [0u8; 20];
    input[..16].copy_from_slice(&guid_bytes(g));
    input[16..].copy_from_slice(&value.to_le_bytes());
    input
}

/// WlanQueryInterface(hClientHandle, pInterfaceGuid, OpCode, pReserved,
/// pdwDataSize, ppData, pWlanOpcodeValueType).
#[unsafe(no_mangle)]
pub extern "system" fn WlanQueryInterface(
    h: usize,
    guid: *const Guid,
    opcode: u32,
    reserved: *mut c_void,
    size: *mut u32,
    data: *mut *mut c_void,
    value_type: *mut u32,
) -> u32 {
    if guid.is_null() || !reserved.is_null() || size.is_null() || data.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let c = match client(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let (p, n) = match answer(c.file, IOCTL_QUERY, &guid_input(guid, opcode)) {
        Ok(a) => a,
        Err(e) => return e,
    };
    // The answer is {value type, data}: the data goes in memory of its own.
    let len = n.saturating_sub(4);
    let out = heap_alloc(len);
    if out.is_null() {
        heap_free(p);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    // SAFETY: `n` bytes the kernel wrote at `p`, `len` allocated at `out`;
    // the caller's outputs, checked not NULL (the value type optional).
    unsafe {
        core::ptr::copy_nonoverlapping(p.add(4), out, len);
        if !value_type.is_null() {
            *value_type = p.cast::<u32>().read_unaligned();
        }
        *size = len as u32;
        *data = out.cast();
    }
    heap_free(p);
    NO_ERROR
}

/// WlanScan(hClientHandle, pInterfaceGuid, pDot11Ssid, pIeData,
/// pReserved): the simulated radio hears every network, so a directed
/// scan (an SSID) is an ordinary one; its end is notified
/// (wlan_notification_acm_scan_complete).
#[unsafe(no_mangle)]
pub extern "system" fn WlanScan(
    h: usize,
    guid: *const Guid,
    _ssid: *const c_void,
    _ie_data: *const c_void,
    reserved: *mut c_void,
) -> u32 {
    if guid.is_null() || !reserved.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let c = match client(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    match control(c.file, IOCTL_SCAN, &guid_bytes(guid), &mut []) {
        Ok(_) => NO_ERROR,
        Err(status) => error(status),
    }
}

/// The notification thread: waits in the device for the next
/// notification and calls the callback with it, until the registration
/// lets it go.
unsafe extern "system" fn notifier_main(parameter: *mut c_void) -> u32 {
    let n = parameter.cast::<Notifier>();
    // SAFETY: the notifier outlives this thread (stop_notifier waits).
    let file = unsafe { (*n).file };
    let mut note = [0u8; NOTE_LEN];
    loop {
        // The registration for no source ends the wait with
        // STATUS_CANCELLED, and the thread with it; a request the kernel
        // could not serve this time (no memory) is asked again, since
        // ending here would lose every later notification unseen.
        let len = match control(file, IOCTL_WAIT, &[], &mut note) {
            Ok(len) => len,
            Err(STATUS_CANCELLED | STATUS_INVALID_HANDLE | STATUS_THREAD_IS_TERMINATING) => break,
            Err(_) => continue,
        };
        if len < 28 {
            continue;
        }
        let word =
            |at: usize| u32::from_le_bytes([note[at], note[at + 1], note[at + 2], note[at + 3]]);
        let mut payload = [0u8; NOTE_LEN - 28];
        let size = (word(24) as usize).min(payload.len());
        payload[..size].copy_from_slice(&note[28..28 + size]);
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&note[8..24]);
        let data = NotificationData {
            source: word(0),
            code: word(4),
            guid,
            data_size: size as u32,
            data: if size == 0 { core::ptr::null_mut() } else { payload.as_mut_ptr().cast() },
        };
        // SAFETY: as above.
        let (callback, context) =
            unsafe { ((*n).callback.load(Ordering::SeqCst), (*n).context.load(Ordering::SeqCst)) };
        if callback != 0 {
            // SAFETY: the WLAN_NOTIFICATION_CALLBACK the client registered.
            unsafe {
                let f = core::mem::transmute::<usize, Callback>(callback);
                f(&data, context as *mut c_void);
            }
        }
    }
    0
}

/// WlanRegisterNotification(hClientHandle, dwNotifSource,
/// bIgnoreDuplicate, funcCallback, pCallbackContext, pReserved,
/// pdwPrevNotifSource). A source with no callback is
/// ERROR_INVALID_PARAMETER; WLAN_NOTIFICATION_SOURCE_NONE stops the
/// notifications and waits for a callback in progress (Microsoft
/// documents that wait). bIgnoreDuplicate is a hint (no duplicate is
/// sent).
#[unsafe(no_mangle)]
pub extern "system" fn WlanRegisterNotification(
    h: usize,
    sources: u32,
    _ignore_duplicate: i32,
    callback: Option<Callback>,
    context: *mut c_void,
    reserved: *mut c_void,
    previous: *mut u32,
) -> u32 {
    let sources = sources & WLAN_NOTIFICATION_SOURCE_ALL;
    if !reserved.is_null() || (sources != WLAN_NOTIFICATION_SOURCE_NONE && callback.is_none()) {
        return ERROR_INVALID_PARAMETER;
    }
    let c = match client(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let mut prev = [0u8; 4];
    if sources == WLAN_NOTIFICATION_SOURCE_NONE {
        // The thread is only waited for once the registration let its
        // wait go: a refused one keeps it, and the notifier with it.
        if let Err(status) = control(c.file, IOCTL_REGISTER, &sources.to_le_bytes(), &mut prev) {
            return error(status);
        }
        let n = with(|slots| {
            let slot = slots.iter_mut().find(|s| s.handle == c.handle)?;
            Some(core::mem::replace(&mut slot.notifier, core::ptr::null_mut()))
        });
        if let Some(n) = n {
            stop_notifier(n);
        }
    } else {
        let callback = callback.map_or(0, |f| f as usize);
        let mut n = c.notifier;
        if n.is_null() {
            n = heap_alloc(size_of::<Notifier>()).cast();
            if n.is_null() {
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            // SAFETY: memory just allocated for one Notifier.
            unsafe {
                n.write(Notifier {
                    file: c.file,
                    callback: AtomicUsize::new(callback),
                    context: AtomicUsize::new(context as usize),
                    thread: 0,
                });
            }
        } else {
            // SAFETY: this handle's notifier.
            unsafe {
                (*n).callback.store(callback, Ordering::SeqCst);
                (*n).context.store(context as usize, Ordering::SeqCst);
            }
        }
        if let Err(status) = control(c.file, IOCTL_REGISTER, &sources.to_le_bytes(), &mut prev) {
            if c.notifier.is_null() {
                heap_free(n.cast());
            }
            return error(status);
        }
        if c.notifier.is_null() {
            // SAFETY: the thread gets the notifier, which lives until
            // stop_notifier has waited for the thread.
            let thread = unsafe {
                CreateThread(
                    core::ptr::null_mut(),
                    0,
                    notifier_main,
                    n.cast(),
                    0,
                    core::ptr::null_mut(),
                )
            };
            if thread == 0 {
                let _ = control(c.file, IOCTL_REGISTER, &0u32.to_le_bytes(), &mut [0u8; 4]);
                heap_free(n.cast());
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            // SAFETY: as above.
            unsafe { (*n).thread = thread };
            with(|slots| {
                if let Some(slot) = slots.iter_mut().find(|s| s.handle == c.handle) {
                    slot.notifier = n;
                }
            });
        }
    }
    if !previous.is_null() {
        // SAFETY: the caller's output.
        unsafe { *previous = u32::from_le_bytes(prev) };
    }
    NO_ERROR
}

/// WlanGetAvailableNetworkList(hClientHandle, pInterfaceGuid, dwFlags,
/// pReserved, ppAvailableNetworkList).
#[unsafe(no_mangle)]
pub extern "system" fn WlanGetAvailableNetworkList(
    h: usize,
    guid: *const Guid,
    flags: u32,
    reserved: *mut c_void,
    list: *mut *mut c_void,
) -> u32 {
    if guid.is_null() || !reserved.is_null() || list.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let c = match client(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    give(answer(c.file, IOCTL_AVAILABLE, &guid_input(guid, flags)), list)
}

/// WlanGetNetworkBssList(hClientHandle, pInterfaceGuid, pDot11Ssid,
/// dot11BssType, bSecurityEnabled, pReserved, ppWlanBssList): with no
/// SSID every BSS (the type and security ignored), with one the BSS type
/// must be infrastructure or independent.
#[unsafe(no_mangle)]
pub extern "system" fn WlanGetNetworkBssList(
    h: usize,
    guid: *const Guid,
    ssid: *const u8,
    bss_type: u32,
    security: i32,
    reserved: *mut c_void,
    list: *mut *mut c_void,
) -> u32 {
    if guid.is_null() || !reserved.is_null() || list.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let c = match client(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    // GUID 0, has SSID 16, DOT11_SSID 20, BSS type 56, security 60.
    let mut input = [0u8; 64];
    input[..16].copy_from_slice(&guid_bytes(guid));
    if !ssid.is_null() {
        input[16] = 1;
        // SAFETY: the caller's DOT11_SSID (ULONG length, 32 bytes).
        let s = unsafe { core::slice::from_raw_parts(ssid, 36) };
        input[20..56].copy_from_slice(s);
    }
    input[56..60].copy_from_slice(&bss_type.to_le_bytes());
    input[60..64].copy_from_slice(&u32::from(security != 0).to_le_bytes());
    give(answer(c.file, IOCTL_BSS_LIST, &input), list)
}

/// WlanGetProfileList(hClientHandle, pInterfaceGuid, pReserved,
/// ppProfileList): names and flags.
#[unsafe(no_mangle)]
pub extern "system" fn WlanGetProfileList(
    h: usize,
    guid: *const Guid,
    reserved: *mut c_void,
    list: *mut *mut c_void,
) -> u32 {
    if guid.is_null() || !reserved.is_null() || list.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let c = match client(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    give(answer(c.file, IOCTL_PROFILES, &guid_bytes(guid)), list)
}

/// WLAN_CONNECTION_PARAMETERS.
#[repr(C)]
pub struct ConnectionParameters {
    mode: u32,
    profile: *const u16,
    ssid: *const u8,
    bssids: *const u8,
    bss_type: u32,
    flags: u32,
}

/// WlanConnect(hClientHandle, pInterfaceGuid, pConnectionParameters,
/// pReserved): a saved profile's name (wlan_connection_mode_profile) or a
/// profile's XML (_temporary_profile); the attempt goes on after the call
/// returns and ends in wlan_notification_acm_connection_complete. The
/// discovery modes are not implemented (ERROR_NOT_SUPPORTED, recorded);
/// _auto and _invalid are ERROR_INVALID_PARAMETER, as documented.
#[unsafe(no_mangle)]
pub extern "system" fn WlanConnect(
    h: usize,
    guid: *const Guid,
    parameters: *const ConnectionParameters,
    reserved: *mut c_void,
) -> u32 {
    if guid.is_null() || parameters.is_null() || !reserved.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: the caller's WLAN_CONNECTION_PARAMETERS, checked not NULL.
    let cp = unsafe { parameters.read_unaligned() };
    match cp.mode {
        WLAN_CONNECTION_MODE_PROFILE | WLAN_CONNECTION_MODE_TEMPORARY_PROFILE => {}
        WLAN_CONNECTION_MODE_DISCOVERY_SECURE | WLAN_CONNECTION_MODE_DISCOVERY_UNSECURE => {
            missing(b"wlanapi.dll!WlanConnect discovery mode", u64::from(cp.mode));
            return ERROR_NOT_SUPPORTED;
        }
        _ => return ERROR_INVALID_PARAMETER,
    }
    if cp.profile.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let max = if cp.mode == WLAN_CONNECTION_MODE_PROFILE { NAME_MAX } else { XML_MAX };
    let Some(n) = wide_len(cp.profile, max) else {
        return if cp.mode == WLAN_CONNECTION_MODE_PROFILE {
            ERROR_INVALID_PARAMETER
        } else {
            ERROR_BAD_PROFILE
        };
    };
    let c = match client(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    // GUID 0, mode 16, flags 20, BSS type 24, has SSID 28, DOT11_SSID 32,
    // BSSID count 68, BSSIDs 72, then the name or XML at 168.
    let mut input = match Input::new(172 + 2 * n) {
        Ok(i) => i,
        Err(e) => return e,
    };
    input.bytes()[..16].copy_from_slice(&guid_bytes(guid));
    input.put32(16, cp.mode);
    input.put32(20, cp.flags);
    input.put32(24, cp.bss_type);
    if !cp.ssid.is_null() {
        // SAFETY: the caller's DOT11_SSID (ULONG length, 32 bytes).
        let s = unsafe { core::slice::from_raw_parts(cp.ssid, 36) };
        if u32::from_le_bytes([s[0], s[1], s[2], s[3]]) > 32 {
            return ERROR_INVALID_PARAMETER;
        }
        input.put32(28, 1);
        input.bytes()[32..68].copy_from_slice(s);
    }
    if !cp.bssids.is_null() {
        // DOT11_BSSID_LIST: NDIS_OBJECT_HEADER (4), uNumOfEntries,
        // uTotalNumOfEntries, then the 6-byte addresses.
        // SAFETY: the caller's list header.
        let head = unsafe { core::slice::from_raw_parts(cp.bssids, 12) };
        let count = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
        if count > CONNECT_BSSIDS {
            missing(b"wlanapi.dll!WlanConnect desired BSSIDs over 16", count as u64);
            return ERROR_NOT_SUPPORTED;
        }
        input.put32(68, count as u32);
        // SAFETY: the list's `count` addresses.
        let list = unsafe { core::slice::from_raw_parts(cp.bssids.add(12), 6 * count) };
        input.bytes()[72..72 + 6 * count].copy_from_slice(list);
    }
    input.put_wide(168, cp.profile, n);
    let mut out = [0u8; 4];
    match control(c.file, IOCTL_CONNECT, input.bytes(), &mut out) {
        Ok(_) => u32::from_le_bytes(out),
        Err(status) => error(status),
    }
}

/// WlanDisconnect(hClientHandle, pInterfaceGuid, pReserved): the
/// connection ends (wlan_notification_acm_disconnecting, then
/// _disconnected); none is no error.
#[unsafe(no_mangle)]
pub extern "system" fn WlanDisconnect(h: usize, guid: *const Guid, reserved: *mut c_void) -> u32 {
    if guid.is_null() || !reserved.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let c = match client(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    match control(c.file, IOCTL_DISCONNECT, &guid_bytes(guid), &mut []) {
        Ok(_) => NO_ERROR,
        Err(status) => error(status),
    }
}

/// WlanGetProfile(hClientHandle, pInterfaceGuid, strProfileName,
/// pReserved, pstrProfileXml, pdwFlags, pdwGrantedAccess): the XML in
/// memory WlanFreeMemory frees. The key comes in plaintext only for
/// WLAN_PROFILE_GET_PLAINTEXT_KEY in *pdwFlags from an elevated caller
/// (the kernel decides); otherwise protected, with no error.
#[unsafe(no_mangle)]
pub extern "system" fn WlanGetProfile(
    h: usize,
    guid: *const Guid,
    name: *const u16,
    reserved: *mut c_void,
    xml: *mut *mut u16,
    flags: *mut u32,
    granted: *mut u32,
) -> u32 {
    if guid.is_null() || name.is_null() || !reserved.is_null() || xml.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let Some(n) = wide_len(name, NAME_MAX) else {
        return ERROR_NOT_FOUND;
    };
    let c = match client(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    // SAFETY: the caller's in/out flags, optional.
    let asked = if flags.is_null() { 0 } else { unsafe { flags.read_unaligned() } };
    // GUID 0, flags 16, name 20.
    let mut input = match Input::new(24 + 2 * n) {
        Ok(i) => i,
        Err(e) => return e,
    };
    input.bytes()[..16].copy_from_slice(&guid_bytes(guid));
    input.put32(16, asked & WLAN_PROFILE_GET_PLAINTEXT_KEY);
    input.put_wide(20, name, n);
    let (p, len) = match answer(c.file, IOCTL_GET_PROFILE, input.bytes()) {
        Ok(a) => a,
        Err(e) => return e,
    };
    // {flags, granted access, XML units}: the XML NUL-terminated in
    // memory of its own; the answer wiped (it may hold a key).
    let units = len.saturating_sub(8) / 2;
    let out = heap_alloc(2 * (units + 1)).cast::<u16>();
    if out.is_null() {
        wipe(p, len);
        heap_free(p);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    // SAFETY: `len` bytes the kernel wrote at `p`, room for `units + 1`
    // at `out`; the caller's outputs (flags and access optional).
    unsafe {
        core::ptr::copy_nonoverlapping(p.add(8), out.cast::<u8>(), 2 * units);
        out.add(units).write(0);
        if !flags.is_null() {
            flags.write_unaligned(p.cast::<u32>().read_unaligned());
        }
        if !granted.is_null() {
            granted.write_unaligned(p.add(4).cast::<u32>().read_unaligned());
        }
        *xml = out;
    }
    wipe(p, len);
    heap_free(p);
    NO_ERROR
}

/// WlanSetProfile(hClientHandle, pInterfaceGuid, dwFlags, strProfileXml,
/// strAllUserProfileSecurity, bOverwrite, pReserved, pdwReasonCode): a
/// profile the schema refuses is ERROR_BAD_PROFILE with its reason code.
/// An all-user profile's own security descriptor is not kept (recorded):
/// the store's is SYSTEM's and Administrators'.
#[unsafe(no_mangle)]
pub extern "system" fn WlanSetProfile(
    h: usize,
    guid: *const Guid,
    flags: u32,
    xml: *const u16,
    security: *const u16,
    overwrite: i32,
    reserved: *mut c_void,
    reason: *mut u32,
) -> u32 {
    if guid.is_null() || xml.is_null() || !reserved.is_null() || reason.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: the caller's output, checked not NULL.
    unsafe { reason.write_unaligned(0) };
    let Some(n) = wide_len(xml, XML_MAX) else {
        // SAFETY: as above.
        unsafe { reason.write_unaligned(WLAN_REASON_CODE_INVALID_PROFILE_SCHEMA) };
        return ERROR_BAD_PROFILE;
    };
    let c = match client(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    if !security.is_null() && flags & 2 == 0 {
        missing(b"wlanapi.dll!WlanSetProfile strAllUserProfileSecurity", 0);
    }
    // GUID 0, flags 16, overwrite 20, XML 24.
    let mut input = match Input::new(28 + 2 * n) {
        Ok(i) => i,
        Err(e) => return e,
    };
    input.bytes()[..16].copy_from_slice(&guid_bytes(guid));
    input.put32(16, flags);
    input.put32(20, u32::from(overwrite != 0));
    input.put_wide(24, xml, n);
    let mut out = [0u8; 8];
    match control(c.file, IOCTL_SET_PROFILE, input.bytes(), &mut out) {
        Ok(_) => {
            let code = u32::from_le_bytes([out[4], out[5], out[6], out[7]]);
            // SAFETY: as above.
            unsafe { reason.write_unaligned(code) };
            u32::from_le_bytes([out[0], out[1], out[2], out[3]])
        }
        Err(status) => error(status),
    }
}

/// WlanDeleteProfile(hClientHandle, pInterfaceGuid, strProfileName,
/// pReserved): ERROR_NOT_FOUND for a name not saved (names are
/// case-sensitive).
#[unsafe(no_mangle)]
pub extern "system" fn WlanDeleteProfile(
    h: usize,
    guid: *const Guid,
    name: *const u16,
    reserved: *mut c_void,
) -> u32 {
    if guid.is_null() || name.is_null() || !reserved.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let Some(n) = wide_len(name, NAME_MAX) else {
        return ERROR_NOT_FOUND;
    };
    let c = match client(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let mut input = match Input::new(20 + 2 * n) {
        Ok(i) => i,
        Err(e) => return e,
    };
    input.bytes()[..16].copy_from_slice(&guid_bytes(guid));
    input.put_wide(16, name, n);
    match control(c.file, IOCTL_DELETE_PROFILE, input.bytes(), &mut []) {
        Ok(_) => NO_ERROR,
        Err(status) => error(status),
    }
}

/// GalaWlanTrialConnect(hClientHandle, pInterfaceGuid, strProfileName,
/// dwSeconds, dwEndpoint): gala's own (no wlanapi function is one, and
/// gala.exe finds it with GetProcAddress): a trial connection with saved
/// profile strProfileName, kept only if the endpoint (an IPv4 address,
/// its octets in memory order as in an in_addr; 0 the network's gateway)
/// answers within dwSeconds, else the previous profile is connected
/// again, by the kernel (ARCHITECTURE "Wireless interfaces and
/// wlanapi", trial connections). ERROR_INVALID_STATE while one is under
/// way; ERROR_NOT_FOUND for a profile not saved.
#[unsafe(no_mangle)]
pub extern "system" fn GalaWlanTrialConnect(
    h: usize,
    guid: *const Guid,
    name: *const u16,
    seconds: u32,
    endpoint: u32,
) -> u32 {
    if guid.is_null() || name.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let Some(n) = wide_len(name, NAME_MAX) else {
        return ERROR_NOT_FOUND;
    };
    let c = match client(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let mut input = match Input::new(28 + 2 * n) {
        Ok(i) => i,
        Err(e) => return e,
    };
    input.bytes()[..16].copy_from_slice(&guid_bytes(guid));
    input.bytes()[16..20].copy_from_slice(&seconds.to_le_bytes());
    input.bytes()[20..24].copy_from_slice(&endpoint.to_le_bytes());
    input.put_wide(24, name, n);
    let mut out = [0u8; 4];
    match control(c.file, IOCTL_TRIAL, input.bytes(), &mut out) {
        Ok(_) => u32::from_le_bytes(out),
        Err(status) => error(status),
    }
}

/// GalaWlanTrialStatus(hClientHandle, pInterfaceGuid, pStatus): the last
/// trial connection's state into the caller's TRIAL_STATUS (32) bytes:
/// state (0 none, 1 under way, 2 kept, 3 rolled back, 4 rolled back and
/// the previous network did not connect), its id, its seconds, the
/// milliseconds since it started (until it ended), the probes sent, the
/// reason its join failed with (0: it joined), the endpoint, whether
/// there was a previous profile.
#[unsafe(no_mangle)]
pub extern "system" fn GalaWlanTrialStatus(h: usize, guid: *const Guid, status: *mut u8) -> u32 {
    if guid.is_null() || status.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let c = match client(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let mut out = [0u8; TRIAL_STATUS];
    match control(c.file, IOCTL_TRIAL_STATUS, &guid_bytes(guid), &mut out) {
        Ok(_) => {
            // SAFETY: the caller's TRIAL_STATUS bytes, checked not NULL.
            unsafe { core::ptr::copy_nonoverlapping(out.as_ptr(), status, TRIAL_STATUS) };
            NO_ERROR
        }
        Err(status) => error(status),
    }
}

/// WlanSetProfileList(hClientHandle, pInterfaceGuid, dwItems,
/// strProfileNames, pReserved): the profiles' order of preference, which
/// must name every saved profile once; a name not saved is
/// ERROR_NOT_FOUND.
#[unsafe(no_mangle)]
pub extern "system" fn WlanSetProfileList(
    h: usize,
    guid: *const Guid,
    items: u32,
    names: *const *const u16,
    reserved: *mut c_void,
) -> u32 {
    if guid.is_null() || names.is_null() || !reserved.is_null() || items == 0 {
        return ERROR_INVALID_PARAMETER;
    }
    let items = items as usize;
    if items > 128 {
        return ERROR_INVALID_PARAMETER;
    }
    let mut size = 20;
    for i in 0..items {
        // SAFETY: the caller's `items` names.
        let s = unsafe { names.add(i).read_unaligned() };
        if s.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let Some(n) = wide_len(s, NAME_MAX) else {
            return ERROR_NOT_FOUND;
        };
        size += 4 + 2 * n;
    }
    let c = match client(h) {
        Ok(c) => c,
        Err(e) => return e,
    };
    // GUID 0, count 16, then each name's {count, units}.
    let mut input = match Input::new(size) {
        Ok(i) => i,
        Err(e) => return e,
    };
    input.bytes()[..16].copy_from_slice(&guid_bytes(guid));
    input.put32(16, items as u32);
    let mut at = 20;
    for i in 0..items {
        // SAFETY: as above.
        let s = unsafe { names.add(i).read_unaligned() };
        let n = wide_len(s, NAME_MAX).unwrap_or(0);
        at = input.put_wide(at, s, n);
    }
    match control(c.file, IOCTL_SET_PROFILE_LIST, input.bytes(), &mut []) {
        Ok(_) => NO_ERROR,
        Err(status) => error(status),
    }
}

/// WlanAllocateMemory(dwMemorySize): NULL with ERROR_NOT_ENOUGH_MEMORY
/// when there is none.
#[unsafe(no_mangle)]
pub extern "system" fn WlanAllocateMemory(size: u32) -> *mut c_void {
    let p = heap_alloc(size as usize);
    if p.is_null() {
        // SAFETY: a plain call.
        unsafe { SetLastError(ERROR_NOT_ENOUGH_MEMORY) };
    }
    p.cast()
}

/// WlanFreeMemory(pMemory): memory a wlanapi function returned.
#[unsafe(no_mangle)]
pub extern "system" fn WlanFreeMemory(memory: *mut c_void) {
    heap_free(memory.cast());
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
