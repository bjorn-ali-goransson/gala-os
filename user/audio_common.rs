// Shared by gala's audio DLLs (mmdevapi.dll and audioses.dll; ROADMAP
// SND step 2, ARCHITECTURE "Sound"), included by each with `include!`
// after it defines `DLL_PREFIX` (`b"<dll>.dll!"`): the runtime a
// `no_std` DLL on `alloc` needs, the ledger, COM's small helpers, the
// kernel's GalaSound service through gala's ntdll, and the task
// allocator.

// The 32-bit build (SysWOW64) takes the memory routines, 64-bit
// division helpers and unwind personality from ntrt's x86 runtime
// (ARCHITECTURE "Plan: WOW64").
#[cfg(target_arch = "x86")]
use ntrt as _;

// The x64 build's memory routines come from gala's ntdll (as other DLLs
// on `alloc` take them).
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

/// MSVC-target codegen references this marker symbol directly (ntrt's
/// x86 runtime defines it on x86).
#[cfg(not(target_arch = "x86"))]
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

pub type HResult = i32;
pub type Guid = [u8; 16];

pub const S_OK: HResult = 0;
pub const S_FALSE: HResult = 1;
pub const E_NOTIMPL: HResult = 0x8000_4001u32 as i32;
pub const E_NOINTERFACE: HResult = 0x8000_4002u32 as i32;
pub const E_POINTER: HResult = 0x8000_4003u32 as i32;
pub const E_UNEXPECTED: HResult = 0x8000_FFFFu32 as i32;
pub const E_OUTOFMEMORY: HResult = 0x8007_000Eu32 as i32;
pub const E_INVALIDARG: HResult = 0x8007_0057u32 as i32;
/// HRESULT_FROM_WIN32(ERROR_NOT_FOUND).
pub const E_NOTFOUND: HResult = 0x8007_0490u32 as i32;
pub const CLASS_E_NOAGGREGATION: HResult = 0x8004_0110u32 as i32;
pub const CLASS_E_CLASSNOTAVAILABLE: HResult = 0x8004_0111u32 as i32;

pub const IID_IUNKNOWN: Guid = guid(0, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
pub const IID_ICLASSFACTORY: Guid = guid(1, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);

pub const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Guid {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

// The ledger is the kernel's, through ntdll; so is GalaSound (gala's
// own service: ARCHITECTURE "Sound").
#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GalaRecordMissing(name: *const u8, length: usize, what: u32, detail: u64) -> u32;
    fn GalaSound(op: u64, handle: u64, arg: u64, buffer: u64, length: u64) -> u32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ole32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ole32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn CoTaskMemAlloc(size: usize) -> *mut u8;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn ExitProcess(code: u32) -> !;
}

/// GalaSound's operations (kernel/src/nt/sound_calls.rs is their
/// reference).
pub const SOUND_ENDPOINTS: u64 = 0;
pub const SOUND_WRITE: u64 = 2;
pub const SOUND_READ: u64 = 3;
pub const SOUND_START: u64 = 4;
pub const SOUND_STOP: u64 = 5;
pub const SOUND_POSITION: u64 = 6;
pub const SOUND_MIX_FORMAT: u64 = 7;
pub const SOUND_SHARE: u64 = 8;
pub const SOUND_RESET: u64 = 9;
pub const SOUND_VOLUME: u64 = 10;
pub const SOUND_EVENT: u64 = 11;

/// GalaSound(Operation, Handle, Argument, Buffer, Length): an NTSTATUS.
pub fn sound(op: u64, handle: u64, arg: u64, buffer: u64, length: u64) -> u32 {
    // SAFETY: the service checks every pointer it is given.
    unsafe { GalaSound(op, handle, arg, buffer, length) }
}

/// An endpoint as GalaSound's ENDPOINTS lists it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Endpoint {
    pub id: u32,
    pub input: bool,
}

/// The device's endpoints (none without a sound device), in the
/// kernel's order.
pub fn endpoints() -> ([Endpoint; 16], usize) {
    let mut recs = [[0u8; 24]; 16];
    let mut count = 0u32;
    let mut out = [Endpoint::default(); 16];
    let st = sound(
        SOUND_ENDPOINTS,
        0,
        (&raw mut count) as usize as u64,
        recs.as_mut_ptr() as usize as u64,
        core::mem::size_of_val(&recs) as u64,
    );
    if st != 0 {
        record(b"GalaSound(ENDPOINTS) failed", LEDGER_OTHER, u64::from(st));
        return (out, 0);
    }
    let n = (count as usize).min(recs.len());
    for (o, r) in out.iter_mut().zip(recs.iter()).take(n) {
        *o = Endpoint {
            id: u32::from_le_bytes([r[0], r[1], r[2], r[3]]),
            input: u32::from_le_bytes([r[4], r[5], r[6], r[7]]) != 0,
        };
    }
    (out, n)
}

/// An endpoint's mix format as GalaSound's MIX_FORMAT answers it.
#[derive(Clone, Copy, Debug, Default)]
pub struct MixFormat {
    pub rate: u32,
    pub channels: u16,
    /// The device's bits per sample, and whether they are float.
    pub device_bits: u16,
    pub device_float: bool,
    pub period_frames: u32,
    pub periods: u32,
}

/// Endpoint `id`'s mix format, or the NTSTATUS saying why not.
pub fn mix_format(id: u32) -> Result<MixFormat, u32> {
    let mut r = [0u8; 24];
    let st = sound(SOUND_MIX_FORMAT, 0, u64::from(id), r.as_mut_ptr() as usize as u64, 24);
    if st != 0 {
        return Err(st);
    }
    let d = |at: usize| u32::from_le_bytes([r[at], r[at + 1], r[at + 2], r[at + 3]]);
    Ok(MixFormat {
        rate: d(4),
        channels: u16::from_le_bytes([r[8], r[9]]),
        device_bits: u16::from_le_bytes([r[10], r[11]]),
        device_float: d(12) & 1 != 0,
        period_frames: d(16),
        periods: d(20),
    })
}

/// The ledger's kinds (GalaRecordMissing's codes).
pub const LEDGER_UNSUPPORTED: u32 = 2;
pub const LEDGER_NOT_IMPLEMENTED: u32 = 3;
pub const LEDGER_OTHER: u32 = 5;

/// Records `<dll>.dll!<what>` in the ledger (printable ASCII; cut at
/// 96 bytes).
pub fn record(what: &[u8], kind: u32, detail: u64) {
    let mut name = [0u8; 96];
    let mut n = 0;
    for &b in DLL_PREFIX.iter().chain(what) {
        if n == name.len() {
            break;
        }
        name[n] = match b {
            b'\\' => b'/',
            b'"' => b'\'',
            0x20..=0x7e => b,
            _ => b'?',
        };
        n += 1;
    }
    // SAFETY: a valid buffer.
    unsafe { GalaRecordMissing(name.as_ptr(), n, kind, detail) };
}

/// Records an interface a QueryInterface (or an Activate, a GetService)
/// did not answer: `QI? <object> {xxxxxxxx-...}`, the first dword as
/// detail.
pub fn record_iid(what: &str, g: &Guid) {
    let mut s = alloc::string::String::new();
    if s.try_reserve(what.len() + 40).is_err() {
        record(what.as_bytes(), LEDGER_OTHER, data1(g));
        return;
    }
    s.push_str(what);
    s.push_str(" {");
    let hex = |s: &mut alloc::string::String, b: u8| {
        for n in [b >> 4, b & 15] {
            s.push(char::from(b"0123456789ABCDEF"[usize::from(n)]));
        }
    };
    for i in [3, 2, 1, 0] {
        hex(&mut s, g[i]);
    }
    s.push('-');
    for i in [5, 4] {
        hex(&mut s, g[i]);
    }
    s.push('-');
    for i in [7, 6] {
        hex(&mut s, g[i]);
    }
    s.push('-');
    for (i, &b) in g[8..].iter().enumerate() {
        if i == 2 {
            s.push('-');
        }
        hex(&mut s, b);
    }
    s.push('}');
    record(s.as_bytes(), LEDGER_OTHER, data1(g));
}

/// The first dword of a GUID (a ledger detail).
pub fn data1(g: &Guid) -> u64 {
    u64::from(u32::from_le_bytes([g[0], g[1], g[2], g[3]]))
}

/// A method gala does not implement: recorded, E_NOTIMPL.
pub fn not_implemented(method: &[u8]) -> HResult {
    record(method, LEDGER_NOT_IMPLEMENTED, 0);
    E_NOTIMPL
}

/// Stores `v` at the caller's output, if any.
pub fn put<T>(out: *mut T, v: T) {
    if !out.is_null() {
        // SAFETY: the caller's output.
        unsafe { out.write(v) };
    }
}

/// A new heap object holding `v` (None when out of memory).
pub fn try_box<T>(v: T) -> Option<*mut T> {
    let layout = core::alloc::Layout::new::<T>();
    // SAFETY: a non-zero-sized layout.
    let p = unsafe { alloc::alloc::alloc(layout) }.cast::<T>();
    if p.is_null() {
        return None;
    }
    // SAFETY: fresh memory for one T.
    unsafe { p.write(v) };
    Some(p)
}

/// Frees an object from `try_box`.
///
/// # Safety
/// `p` came from `try_box::<T>` and is not used after.
pub unsafe fn free_box<T>(p: *mut T) {
    // SAFETY: as the caller promises.
    unsafe {
        core::ptr::drop_in_place(p);
        alloc::alloc::dealloc(p.cast(), core::alloc::Layout::new::<T>());
    }
}

/// `bytes` in memory from the task allocator (CoTaskMemAlloc), which
/// the caller frees with CoTaskMemFree; null when out of memory.
pub fn task_copy(bytes: &[u8]) -> *mut u8 {
    // SAFETY: a plain allocation.
    let p = unsafe { CoTaskMemAlloc(bytes.len().max(1)) };
    if !p.is_null() {
        // SAFETY: `p` has room for `bytes`.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len()) };
    }
    p
}

/// A NUL-terminated UTF-16 copy of `s` from the task allocator.
pub fn task_wide(s: &str) -> *mut u16 {
    let n = s.encode_utf16().count() + 1;
    // SAFETY: a plain allocation.
    let p = unsafe { CoTaskMemAlloc(n * 2) }.cast::<u16>();
    if !p.is_null() {
        for (i, c) in s.encode_utf16().chain(core::iter::once(0)).enumerate() {
            // SAFETY: `p` has room for `n` units.
            unsafe { p.add(i).write(c) };
        }
    }
    p
}

#[repr(C)]
pub struct VTable<const N: usize>(pub [*const (); N]);
// SAFETY: function pointers only.
unsafe impl<const N: usize> Sync for VTable<N> {}

/// The IID a caller passed (None for a null pointer).
pub fn iid_at(riid: *const Guid) -> Option<Guid> {
    // SAFETY: the caller's IID, when not null.
    (!riid.is_null()).then(|| unsafe { *riid })
}

/// DllCanUnloadNow: S_FALSE (gala does not unload its audio DLLs).
#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> HResult {
    S_FALSE
}

/// DllMain (the entry point our link flags name).
#[unsafe(no_mangle)]
pub extern "system" fn mainCRTStartup(_instance: usize, _reason: u32, _reserved: usize) -> i32 {
    1
}

/// A panic is a bug (or the heap ran out): its location goes to the
/// ledger (`<dll>.dll!panic <file>`, the line as detail) and the process
/// ends with STATUS_STACK_BUFFER_OVERRUN (fail-fast), as gala's other
/// DLLs do.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let mut text = [0u8; 80];
    let mut n = 0;
    let line = info.location().map_or(0, |l| {
        for &b in b"panic ".iter().chain(l.file().as_bytes()) {
            if n < text.len() {
                text[n] = b;
                n += 1;
            }
        }
        l.line()
    });
    record(&text[..n], LEDGER_OTHER, line.into());
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xc000_0409) }
}
