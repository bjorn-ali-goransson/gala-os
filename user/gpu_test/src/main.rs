//! The GPU for Windows programs (ROADMAP AMD, ARCHITECTURE "The kernel
//! interface (A4)", "The NT side: `\Device\Gpu0` and GalaGpu"): amdgpu's
//! interface through `\Device\Gpu0` and NtDeviceIoControlFile, the calls
//! the gala winsys (RADV's `ac_linux_drm.h` for Windows) makes. It mirrors
//! user/lx/drm_test, the render node's spec, call for call.
//!
//! **No real Windows has this interface**: on Windows `\\.\Gpu0` does not
//! exist (a GPU is reached through D3DKMT and its kernel-mode driver), so
//! there is nothing to record there. The expected results are amdgpu's
//! own semantics (Linux 6.18's amdgpu_gem.c, amdgpu_cs.c, amdgpu_ctx.c,
//! amdgpu_kms.c and drm.h, as drm_test's are), each errno as the NTSTATUS
//! the ABI maps it to, and the ABI's own rules for handles. Elsewhere
//! (`on_gala` false) it says it is skipped and exits 0.
//!
//! Run by the `gpu_test` scenario (`amdgpu=sim`):
//! - the device: `\Device\Gpu0` opens (NtCreateFile), and so does
//!   `\\.\Gpu0` (CreateFileW); a name below it and `\Device\Gpu1` do not
//!   exist; a Low-integrity token (impersonated) may not open it
//!   (STATUS_ACCESS_DENIED: the device's descriptor);
//! - the calls: VERSION and GET_CAP; GEM_FLINK refused as on a render
//!   node; a number gala does not have, and a code of another device;
//!   INFO, an answer cut at the caller's return_size and an argument cut
//!   at the caller's output length;
//! - buffer objects: create (handles from 1), their error cases, GEM_MMAP
//!   and GALA_GPU_MMAP (two views of one object, the past-the-end and
//!   no-object cases), close and the lowest free handle again;
//! - GPU addresses: GEM_VA and its error cases;
//! - a submission: a context, a sync object out, the waits before it
//!   (no fence; WAIT_FOR_SUBMIT with a deadline now and 100 ms ahead,
//!   which waits that long: STATUS_IO_TIMEOUT), a user APC ending a
//!   wait (STATUS_USER_APC), the CS and its waits (SYNCOBJ_WAIT,
//!   WAIT_CS), its error cases;
//! - sync objects: signalled, timeline, query, destroy and signal of no
//!   object;
//! - a submission to more than one ring (a gang: the last IB's ring's
//!   sequence number, four rings and MAX_IBS IBs a ring at most);
//! - GEM_VA's sync objects (a timeline point or a binary fence out,
//!   input sync objects, DELAY_UPDATE, the error cases);
//! - SYNCOBJ_EVENTFD with an event's handle in the fd field: set once
//!   when the point signals; no handle, another type of object and an
//!   event handle without EVENT_MODIFY_STATE refused;
//! - handles: a buffer object exported as a section (NtQuerySection
//!   sizes it, NtMapViewOfSection maps it, importing it back gives the
//!   same handle), a sync object and a sync file exported, which are no
//!   waitable objects; a value that is no handle, a handle of another
//!   type;
//! - `gala gpu` run while the objects exist, listing this open;
//! - another process (`child`): its own open names none of the parent's
//!   objects (NOT_FOUND, ACCESS_DENIED, INVALID_PARAMETER as amdgpu
//!   answers), and the objects passed to it do cross: the buffer by an
//!   inherited section handle (imported, mapped, the parent's words
//!   read), the sync object by a handle the parent duplicated into it
//!   (its value written in the shared buffer), imported and waited on.
//!
//! Prints `gpu_test: ok` (the child `gpu_test child: ok`) or names the
//! failing check's line, what it got and what it wanted.
//!
//! Argument `hang` (scenario `gpu_statedump`): an open, a buffer
//! exported as a section and a sync object exported, then a wait for
//! ever, so the run times out and the state dump must list the three
//! handles (`statedump: gpu:` lines).

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::fmt::Write;
use ntrt::*;

// ---- the ABI --------------------------------------------------------------

/// IOCTL_GALA_GPU(nr): CTL_CODE(FILE_DEVICE_VIDEO, 0x900 + nr,
/// METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS).
const fn ioctl_code(nr: u32) -> u32 {
    (0x23 << 16) | (3 << 14) | ((0x900 + nr) << 2)
}

const VERSION: u32 = 0x00;
const GEM_CLOSE: u32 = 0x09;
const GEM_FLINK: u32 = 0x0a;
const GET_CAP: u32 = 0x0c;
const PRIME_HANDLE_TO_FD: u32 = 0x2d;
const PRIME_FD_TO_HANDLE: u32 = 0x2e;
const SYNCOBJ_CREATE: u32 = 0xbf;
const SYNCOBJ_DESTROY: u32 = 0xc0;
const SYNCOBJ_HANDLE_TO_FD: u32 = 0xc1;
const SYNCOBJ_FD_TO_HANDLE: u32 = 0xc2;
const SYNCOBJ_WAIT: u32 = 0xc3;
const SYNCOBJ_SIGNAL: u32 = 0xc5;
const SYNCOBJ_TIMELINE_WAIT: u32 = 0xca;
const SYNCOBJ_EVENTFD: u32 = 0xcf;
const SYNCOBJ_QUERY: u32 = 0xcb;
const SYNCOBJ_TIMELINE_SIGNAL: u32 = 0xcd;
const GEM_CREATE: u32 = 0x40;
const GEM_MMAP: u32 = 0x41;
const CTX: u32 = 0x42;
const CS: u32 = 0x44;
const INFO: u32 = 0x45;
const GEM_VA: u32 = 0x48;
const WAIT_CS: u32 = 0x49;
/// GALA_GPU_MMAP: gala's mmap of a GEM_MMAP offset.
const MMAP: u32 = 0xf0;

const CAP_PRIME: u64 = 0x5;
const CAP_SYNCOBJ_TIMELINE: u64 = 0x14;
const DOMAIN_GTT: u64 = 0x2;
const DOMAIN_VRAM: u64 = 0x4;
const VA_OP_MAP: u32 = 1;
const VA_OP_UNMAP: u32 = 2;
const VA_OP_CLEAR: u32 = 3;
const VM_DELAY_UPDATE: u32 = 1;
const VA_RWX: u32 = 2 | 4 | 8;
const INFO_DEV_INFO: u32 = 0x16;
const INFO_HW_IP_INFO: u32 = 0x02;
const INFO_MAX_IBS: u32 = 0x22;
const HW_IP_GFX: u32 = 0;
const HW_IP_COMPUTE: u32 = 1;
const CHUNK_IB: u32 = 1;
const CHUNK_SYNCOBJ_OUT: u32 = 5;
const CTX_ALLOC: u32 = 1;
const CTX_FREE: u32 = 2;
const WAIT_ALL: u32 = 1;
const WAIT_FOR_SUBMIT: u32 = 2;
const WAIT_AVAILABLE: u32 = 4;
const DRM_RDWR: u32 = 0o2;
const DRM_CLOEXEC: u32 = 0o2000000;
const EXPORT_SYNC_FILE: u32 = 1;
const PROT_RW: u32 = 3;

// The statuses the ABI gives amdgpu's errnos.
const STATUS_INVALID_PARAMETER: NtStatus = 0xc000_000d; // EINVAL
const STATUS_NOT_FOUND: NtStatus = 0xc000_0225; // ENOENT
const STATUS_ACCESS_DENIED: NtStatus = 0xc000_0022; // EACCES
const STATUS_IO_TIMEOUT: NtStatus = 0xc000_00b5; // ETIME
const STATUS_USER_APC: NtStatus = 0x0000_00c0; // EINTR
const STATUS_ACCESS_VIOLATION: NtStatus = 0xc000_0005; // EFAULT
const STATUS_INVALID_DEVICE_REQUEST: NtStatus = 0xc000_0010;
const STATUS_OBJECT_NAME_NOT_FOUND: NtStatus = 0xc000_0034;
const STATUS_OBJECT_TYPE_MISMATCH: NtStatus = 0xc000_0024;

const IB_VA: u64 = 0x40_0000;
const BO_SIZE: usize = 65536;
const LAST_WORD: usize = BO_SIZE / 4 - 1;
const SECTION_HANDLE_WORD: usize = 1;

// ---- Win32 and NT calls ---------------------------------------------------

#[repr(C)]
struct ProcessInformation {
    process: *mut c_void,
    thread: *mut c_void,
    process_id: u32,
    thread_id: u32,
}

#[repr(C)]
struct StartupInfo {
    cb: u32,
    rest: [u8; 100],
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        disposition: u32,
        flags: u32,
        template: *mut c_void,
    ) -> *mut c_void;
    fn CloseHandle(h: *mut c_void) -> i32;
    fn GetLastError() -> u32;
    fn GetCommandLineW() -> *const u16;
    fn GetModuleFileNameW(module: *mut c_void, name: *mut u16, size: u32) -> u32;
    #[allow(clippy::too_many_arguments)]
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *const c_void,
        thread_attributes: *const c_void,
        inherit: i32,
        flags: u32,
        environment: *const c_void,
        directory: *const u16,
        startup: *const StartupInfo,
        info: *mut ProcessInformation,
    ) -> i32;
    fn ResumeThread(thread: *mut c_void) -> u32;
    fn WaitForSingleObject(h: *mut c_void, ms: u32) -> u32;
    fn GetExitCodeProcess(process: *mut c_void, code: *mut u32) -> i32;
    fn TerminateProcess(process: *mut c_void, code: u32) -> i32;
    fn GetCurrentProcess() -> *mut c_void;
    fn DuplicateHandle(
        from: *mut c_void,
        h: usize,
        to: *mut c_void,
        out: *mut usize,
        access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
}

#[link(name = "advapi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    fn DuplicateTokenEx(
        token: *mut c_void,
        access: u32,
        attributes: *const c_void,
        level: u32,
        kind: u32,
        new: *mut *mut c_void,
    ) -> i32;
    fn SetTokenInformation(token: *mut c_void, class: u32, info: *const u8, len: u32) -> i32;
    fn SetThreadToken(thread: *mut c_void, token: *mut c_void) -> i32;
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    #[allow(clippy::too_many_arguments)]
    fn NtDeviceIoControlFile(
        file: usize,
        event: usize,
        apc: usize,
        apc_context: usize,
        iosb: *mut IoStatusBlock,
        code: u32,
        input: *const u8,
        input_length: u32,
        output: *mut u8,
        output_length: u32,
    ) -> NtStatus;
}

// ---- output and checks ----------------------------------------------------

/// One line of output, built without allocating.
struct Line {
    buf: [u8; 240],
    len: usize,
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = (self.len + s.len()).min(self.buf.len());
        self.buf[self.len..end].copy_from_slice(&s.as_bytes()[..end - self.len]);
        self.len = end;
        Ok(())
    }
}

macro_rules! say {
    ($($arg:tt)*) => {{
        let mut l = Line { buf: [0; 240], len: 0 };
        let _ = write!(l, $($arg)*);
        let _ = l.write_str("\r\n");
        print(core::str::from_utf8(&l.buf[..l.len]).unwrap_or("?\r\n"));
    }};
}

/// Which program this is in messages ("gpu_test" or "gpu_test child").
static mut WHO: &str = "gpu_test";

fn who() -> &'static str {
    // SAFETY: written once, before anything else runs, by one thread.
    unsafe { WHO }
}

struct Checks;

impl Checks {
    #[track_caller]
    fn eq(&self, what: &str, got: u64, want: u64) -> Result<(), u32> {
        if got == want {
            return Ok(());
        }
        let line = core::panic::Location::caller().line();
        say!("{}: {what}: got {got:#x}, want {want:#x} (line {line})", who());
        Err(line)
    }

    #[track_caller]
    fn ok(&self, what: &str, cond: bool, detail: u64) -> Result<(), u32> {
        if cond {
            return Ok(());
        }
        let line = core::panic::Location::caller().line();
        say!("{}: {what}: failed ({detail:#x}) (line {line})", who());
        Err(line)
    }

    /// A call's status.
    #[track_caller]
    fn st(&self, what: &str, got: NtStatus, want: NtStatus) -> Result<(), u32> {
        self.eq(what, got.into(), want.into())
    }
}

// ---- argument records -----------------------------------------------------

/// An argument struct: bytes at amdgpu_drm.h's offsets.
#[derive(Clone, Copy)]
struct Arg<const N: usize>([u8; N]);

impl<const N: usize> Arg<N> {
    fn new() -> Self {
        Arg([0; N])
    }
    fn u32(mut self, at: usize, v: u32) -> Self {
        self.0[at..at + 4].copy_from_slice(&v.to_le_bytes());
        self
    }
    fn u64(mut self, at: usize, v: u64) -> Self {
        self.0[at..at + 8].copy_from_slice(&v.to_le_bytes());
        self
    }
    fn get32(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.0[at..at + 4].try_into().unwrap())
    }
    fn get64(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.0[at..at + 8].try_into().unwrap())
    }
}

/// The open's handle.
static mut GPU: usize = 0;

fn gpu() -> usize {
    // SAFETY: written once by the opening thread before any call.
    unsafe { GPU }
}

/// NtDeviceIoControlFile(IOCTL_GALA_GPU(nr)) with `arg` as input (its
/// first `input` bytes) and output (its first `output`): the status and
/// the bytes written.
fn call_sized<const N: usize>(
    h: usize,
    nr: u32,
    arg: &mut Arg<N>,
    input: usize,
    output: usize,
) -> (NtStatus, usize) {
    let mut iosb = IoStatusBlock { status: 0, information: 0xdead };
    let p = arg.0.as_mut_ptr();
    // SAFETY: the buffer is ours and as long as the lengths say.
    let st = unsafe {
        NtDeviceIoControlFile(
            h,
            0,
            0,
            0,
            &mut iosb,
            ioctl_code(nr),
            p,
            input as u32,
            p,
            output as u32,
        )
    };
    (st, iosb.information)
}

/// The usual call: the whole struct in and out, on open `h`.
fn call<const N: usize>(h: usize, nr: u32, arg: &mut Arg<N>) -> NtStatus {
    call_sized(h, nr, arg, N, N).0
}

fn create(h: usize, size: u64, domains: u64) -> (NtStatus, u32) {
    let mut a = Arg::<32>::new().u64(0, size).u64(16, domains);
    let st = call(h, GEM_CREATE, &mut a);
    (st, a.get32(0))
}

fn va(h: usize, handle: u32, op: u32, addr: u64, size: u64) -> NtStatus {
    let mut a =
        Arg::<64>::new().u32(0, handle).u32(8, op).u32(12, VA_RWX).u64(16, addr).u64(32, size);
    call(h, GEM_VA, &mut a)
}

fn mmap_offset(h: usize, handle: u32) -> (NtStatus, u64) {
    let mut a = Arg::<8>::new().u32(0, handle);
    let st = call(h, GEM_MMAP, &mut a);
    (st, a.get64(0))
}

/// GALA_GPU_MMAP: (status, the view's address).
fn map(h: usize, offset: u64, len: u64) -> (NtStatus, usize) {
    let mut a = Arg::<24>::new().u64(0, offset).u64(8, len).u32(16, PROT_RW);
    let st = call(h, MMAP, &mut a);
    (st, a.get64(0) as usize)
}

fn syncobj_create(h: usize, flags: u32) -> (NtStatus, u32) {
    let mut a = Arg::<8>::new().u32(4, flags);
    let st = call(h, SYNCOBJ_CREATE, &mut a);
    (st, a.get32(0))
}

fn syncobj_wait(h: usize, handle: u32, timeout: i64, flags: u32) -> NtStatus {
    let handles = [handle];
    let mut a = Arg::<40>::new()
        .u64(0, handles.as_ptr() as u64)
        .u64(8, timeout as u64)
        .u32(16, 1)
        .u32(20, flags);
    call(h, SYNCOBJ_WAIT, &mut a)
}

/// One compute IB at `ib_va` on context `ctx`, signalling `syncobj`:
/// (status, sequence number).
fn submit(h: usize, ctx: u32, ib_va: u64, syncobj: u32) -> (NtStatus, u64) {
    let ib = Arg::<32>::new().u64(8, ib_va).u32(16, 16).u32(20, HW_IP_COMPUTE);
    let out = [syncobj];
    let chunks = [
        Arg::<16>::new().u32(0, CHUNK_IB).u32(4, 8).u64(8, ib.0.as_ptr() as u64),
        Arg::<16>::new().u32(0, CHUNK_SYNCOBJ_OUT).u32(4, 1).u64(8, out.as_ptr() as u64),
    ];
    let pointers = [chunks[0].0.as_ptr() as u64, chunks[1].0.as_ptr() as u64];
    let mut cs = Arg::<24>::new().u32(0, ctx).u32(8, 2).u64(16, pointers.as_ptr() as u64);
    let st = call(h, CS, &mut cs);
    (st, cs.get64(0))
}

/// The most IBs a test submission carries (one past compute's MAX_IBS).
const MAX_TEST_IBS: usize = 126;

/// A submission of one 16-byte IB at `ib_va` per (ip, ring) of `rings`,
/// in that order, signalling `syncobj`: (status, sequence number).
fn submit_gang(
    h: usize,
    ctx: u32,
    ib_va: u64,
    rings: &[(u32, u32)],
    syncobj: u32,
) -> (NtStatus, u64) {
    let mut ibs = [Arg::<32>::new(); MAX_TEST_IBS];
    let mut chunks = [Arg::<16>::new(); MAX_TEST_IBS + 1];
    let mut pointers = [0u64; MAX_TEST_IBS + 1];
    let out = [syncobj];
    let n = rings.len();
    for (i, (ip, ring)) in rings.iter().enumerate() {
        ibs[i] = Arg::<32>::new().u64(8, ib_va).u32(16, 16).u32(20, *ip).u32(28, *ring);
    }
    for i in 0..n {
        chunks[i] = Arg::<16>::new().u32(0, CHUNK_IB).u32(4, 8).u64(8, ibs[i].0.as_ptr() as u64);
    }
    chunks[n] = Arg::<16>::new().u32(0, CHUNK_SYNCOBJ_OUT).u32(4, 1).u64(8, out.as_ptr() as u64);
    for i in 0..=n {
        pointers[i] = chunks[i].0.as_ptr() as u64;
    }
    let mut cs =
        Arg::<24>::new().u32(0, ctx).u32(8, n as u32 + 1).u64(16, pointers.as_ptr() as u64);
    let st = call(h, CS, &mut cs);
    (st, cs.get64(0))
}

fn wait_cs(h: usize, ctx: u32, ip: u32, ring: u32, seq: u64) -> NtStatus {
    let mut w = Arg::<32>::new().u64(0, seq).u32(16, ip).u32(24, ring).u32(28, ctx);
    call(h, WAIT_CS, &mut w)
}

/// GEM_VA of 4 KiB of `handle` at `addr` with its sync objects: the
/// update's fence out to (`out`, point), after the `ins` at `input`.
fn va_sync(
    h: usize,
    handle: u32,
    op: u32,
    flags: u32,
    addr: u64,
    out: (u32, u64),
    (input, ins): (u64, u32),
) -> NtStatus {
    let mut a = Arg::<64>::new()
        .u32(0, handle)
        .u32(8, op)
        .u32(12, VA_RWX | flags)
        .u64(16, addr)
        .u64(32, 4096)
        .u64(40, out.1)
        .u32(48, out.0)
        .u32(52, ins)
        .u64(56, input);
    call(h, GEM_VA, &mut a)
}

fn query_point(h: usize, t: u32) -> (NtStatus, u64) {
    let (handles, mut points) = ([t], [0u64]);
    let mut q = Arg::<24>::new()
        .u64(0, handles.as_ptr() as u64)
        .u64(8, points.as_mut_ptr() as u64)
        .u32(16, 1);
    let st = call(h, SYNCOBJ_QUERY, &mut q);
    (st, points[0])
}

fn timeline_signal(h: usize, t: u32, point: u64) -> NtStatus {
    let (handles, points) = ([t], [point]);
    let mut ts =
        Arg::<24>::new().u64(0, handles.as_ptr() as u64).u64(8, points.as_ptr() as u64).u32(16, 1);
    call(h, SYNCOBJ_TIMELINE_SIGNAL, &mut ts)
}

/// SYNCOBJ_EVENTFD with `event` (a handle) in the fd field.
fn watch(h: usize, handle: u32, flags: u32, point: u64, event: usize, pad: u32) -> NtStatus {
    let mut a = Arg::<24>::new()
        .u32(0, handle)
        .u32(4, flags)
        .u64(8, point)
        .u32(16, event as u32)
        .u32(20, pad);
    call(h, SYNCOBJ_EVENTFD, &mut a)
}

/// The kernel's monotonic clock in ns, the one amdgpu's absolute
/// timeouts are on: KUSER_SHARED_DATA's InterruptTime (+0x8, 100 ns
/// units) times 100.
fn now_ns() -> i64 {
    loop {
        // SAFETY: KUSER_SHARED_DATA is mapped read-only in every process;
        // KSYSTEM_TIME's LowPart, High1Time, High2Time.
        let (high1, low, high2) = unsafe {
            (
                core::ptr::read_volatile(0x7ffe_000c as *const u32),
                core::ptr::read_volatile(0x7ffe_0008 as *const u32),
                core::ptr::read_volatile(0x7ffe_0010 as *const u32),
            )
        };
        if high1 == high2 {
            return ((u64::from(high1) << 32 | u64::from(low)) * 100) as i64;
        }
    }
}

fn wide_z<const N: usize>(s: &str) -> [u16; N] {
    let mut w = [0u16; N];
    for (i, b) in s.bytes().enumerate().take(N - 1) {
        w[i] = u16::from(b);
    }
    w
}

fn open_nt(name: &[u16]) -> (NtStatus, usize) {
    let us = UnicodeString::new(name);
    let attrs = ObjectAttributes::new(&us, Handle(0), OBJ_CASE_INSENSITIVE);
    let (st, h, _) = open_file(&attrs, GENERIC_READ | GENERIC_WRITE, 3, 0);
    (st, h.0)
}

// ---- the parent -----------------------------------------------------------

fn device(c: &Checks) -> Result<(), u32> {
    let (st, h) = open_nt(&wide!("\\Device\\Gpu0"));
    c.st("NtOpenFile(\\Device\\Gpu0)", st, STATUS_SUCCESS)?;
    // SAFETY: before any other use.
    unsafe { GPU = h };
    let name: [u16; 10] = wide_z("\\\\.\\Gpu0");
    // SAFETY: a NUL-terminated name; the handle is closed below.
    let win32 = unsafe {
        CreateFileW(name.as_ptr(), 0xc000_0000, 3, core::ptr::null(), 3, 0, core::ptr::null_mut())
    };
    c.ok("CreateFileW(\\\\.\\Gpu0)", win32 as isize != -1, unsafe { GetLastError() }.into())?;
    // SAFETY: our handle.
    unsafe { CloseHandle(win32) };
    let (st, _) = open_nt(&wide!("\\Device\\Gpu0\\below"));
    c.st("NtOpenFile(\\Device\\Gpu0\\below)", st, STATUS_OBJECT_NAME_NOT_FOUND)?;
    let (st, _) = open_nt(&wide!("\\Device\\Gpu1"));
    c.st("NtOpenFile(\\Device\\Gpu1)", st, STATUS_OBJECT_NAME_NOT_FOUND)?;
    // A Low-integrity token may not open it.
    let low = low_token();
    c.ok("a Low-integrity token", !low.is_null(), 0)?;
    // SAFETY: our token, impersonated by this thread and then dropped.
    unsafe {
        c.ok("SetThreadToken(Low)", SetThreadToken(core::ptr::null_mut(), low) != 0, 0)?;
        let (st, _) = open_nt(&wide!("\\Device\\Gpu0"));
        SetThreadToken(core::ptr::null_mut(), core::ptr::null_mut());
        CloseHandle(low);
        c.st("NtOpenFile(\\Device\\Gpu0) at Low integrity", st, STATUS_ACCESS_DENIED)?;
    }
    say!("gpu_test: \\Device\\Gpu0 opened; a Low-integrity token refused");
    Ok(())
}

/// A copy of our token at Low integrity, for impersonation (or null).
fn low_token() -> *mut c_void {
    let null = core::ptr::null_mut();
    let (mut token, mut low) = (null, null);
    // SAFETY: plain calls with our handles and buffers.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), 0x2 | 0x4 | 0x8 | 0x80, &mut token) == 0 {
            return null;
        }
        // SecurityImpersonation, TokenImpersonation.
        let ok = DuplicateTokenEx(token, 0, core::ptr::null(), 2, 2, &mut low);
        CloseHandle(token);
        if ok == 0 {
            return null;
        }
        // TOKEN_MANDATORY_LABEL {SID*, SE_GROUP_INTEGRITY} then S-1-16-4096.
        let mut label = [0u8; 28];
        let sid = label.as_ptr() as u64 + 16;
        label[0..8].copy_from_slice(&sid.to_le_bytes());
        label[8..12].copy_from_slice(&0x20u32.to_le_bytes());
        label[16..28].copy_from_slice(&[1, 1, 0, 0, 0, 0, 0, 16, 0, 0x10, 0, 0]);
        if SetTokenInformation(low, 25, label.as_ptr(), 28) == 0 {
            CloseHandle(low);
            return null;
        }
    }
    low
}

fn version(c: &Checks) -> Result<(), u32> {
    let h = gpu();
    let mut v = Arg::<64>::new();
    c.st("VERSION (lengths)", call(h, VERSION, &mut v), STATUS_SUCCESS)?;
    c.eq("VERSION's name_len", v.get64(16), 6)?;
    let mut name = [0u8; 8];
    let mut v = Arg::<64>::new().u64(16, 8).u64(24, name.as_mut_ptr() as u64);
    c.st("VERSION", call(h, VERSION, &mut v), STATUS_SUCCESS)?;
    c.ok("VERSION's name", &name[..6] == b"amdgpu", 0)?;
    c.eq("VERSION's major", v.get32(0).into(), 3)?;
    let mut cap = Arg::<16>::new().u64(0, CAP_PRIME);
    c.st("GET_CAP(PRIME)", call(h, GET_CAP, &mut cap), STATUS_SUCCESS)?;
    c.eq("GET_CAP(PRIME)'s value", cap.get64(8), 3)?;
    let mut cap = Arg::<16>::new().u64(0, CAP_SYNCOBJ_TIMELINE);
    c.st("GET_CAP(SYNCOBJ_TIMELINE)", call(h, GET_CAP, &mut cap), STATUS_SUCCESS)?;
    c.eq("GET_CAP(SYNCOBJ_TIMELINE)'s value", cap.get64(8), 1)?;
    let mut fl = Arg::<8>::new().u32(0, 1);
    c.st("GEM_FLINK", call(h, GEM_FLINK, &mut fl), STATUS_ACCESS_DENIED)?;
    let mut any = Arg::<16>::new();
    c.st("IOCTL_GALA_GPU(0x3f)", call(h, 0x3f, &mut any), STATUS_INVALID_PARAMETER)?;
    let mut iosb = IoStatusBlock { status: 0, information: 0 };
    // SAFETY: no buffers.
    let st = unsafe {
        NtDeviceIoControlFile(
            h,
            0,
            0,
            0,
            &mut iosb,
            0x0022_0000,
            core::ptr::null(),
            0,
            core::ptr::null_mut(),
            0,
        )
    };
    c.st("an IOCTL of another device type", st, STATUS_INVALID_DEVICE_REQUEST)?;
    say!("gpu_test: VERSION amdgpu 3, PRIME and timelines; FLINK refused");
    Ok(())
}

fn info(c: &Checks) -> Result<(), u32> {
    let h = gpu();
    let mut dev = [0u32; 112];
    let mut q = Arg::<32>::new().u64(0, dev.as_mut_ptr() as u64).u32(8, 448).u32(12, INFO_DEV_INFO);
    c.st("INFO(DEV_INFO)", call(h, INFO, &mut q), STATUS_SUCCESS)?;
    c.eq("DEV_INFO's device_id", dev[0].into(), 0x7550)?;
    c.eq("DEV_INFO's family", dev[4].into(), 152)?;
    let mut small = [0u32, 0xdead_beef];
    let mut q = Arg::<32>::new().u64(0, small.as_mut_ptr() as u64).u32(8, 4).u32(12, INFO_DEV_INFO);
    c.st("INFO(DEV_INFO, 4 bytes)", call(h, INFO, &mut q), STATUS_SUCCESS)?;
    c.ok("only 4 bytes written", small == [0x7550, 0xdead_beef], small[1].into())?;
    // The argument itself shorter than the kernel's (16 of 32 bytes: the
    // query's args are zero, HW_IP_INFO's type 0 is GFX).
    let mut ip = [0u32; 8];
    let mut q = Arg::<32>::new()
        .u64(0, ip.as_mut_ptr() as u64)
        .u32(8, 32)
        .u32(12, INFO_HW_IP_INFO)
        .u32(16, HW_IP_COMPUTE);
    c.st("INFO(HW_IP_INFO, compute)", call(h, INFO, &mut q), STATUS_SUCCESS)?;
    c.eq("HW_IP_INFO's version", ip[0].into(), 12)?;
    c.eq("HW_IP_INFO's available_rings", ip[6].into(), 0xf)?;
    // amdgpu_ring_max_ibs for each of the ten IP types, cut at 8 bytes.
    let mut max = [0xdead_beef_u32; 11];
    let mut q = Arg::<32>::new().u64(0, max.as_mut_ptr() as u64).u32(8, 40).u32(12, INFO_MAX_IBS);
    c.st("INFO(MAX_IBS)", call(h, INFO, &mut q), STATUS_SUCCESS)?;
    c.ok("MAX_IBS", max == [192, 125, 49, 49, 49, 49, 49, 49, 16, 49, 0xdead_beef], max[1].into())?;
    let mut max = [0xdead_beef_u32; 3];
    let mut q = Arg::<32>::new().u64(0, max.as_mut_ptr() as u64).u32(8, 8).u32(12, INFO_MAX_IBS);
    c.st("INFO(MAX_IBS, 8 bytes)", call(h, INFO, &mut q), STATUS_SUCCESS)?;
    c.ok("only gfx and compute written", max == [192, 125, 0xdead_beef], max[2].into())?;
    let mut q = Arg::<32>::new().u64(0, ip.as_mut_ptr() as u64).u32(8, 0).u32(12, INFO_DEV_INFO);
    c.st("INFO with return_size 0", call(h, INFO, &mut q), STATUS_INVALID_PARAMETER)?;
    let mut q = Arg::<32>::new().u32(8, 8).u32(12, INFO_DEV_INFO);
    c.st("INFO with no return_pointer", call(h, INFO, &mut q), STATUS_INVALID_PARAMETER)?;
    say!(
        "gpu_test: INFO: gfx1201 (0x7550), compute rings 0xf, MAX_IBS, answers cut at return_size"
    );
    Ok(())
}

/// The first object (64 KiB GTT) and its GEM_MMAP offset.
static mut BO: (u32, u64) = (0, 0);

fn gem(c: &Checks) -> Result<(), u32> {
    let h = gpu();
    let (st, bo) = create(h, BO_SIZE as u64, DOMAIN_GTT);
    c.st("GEM_CREATE(64 KiB, GTT)", st, STATUS_SUCCESS)?;
    c.eq("its handle", bo.into(), 1)?;
    // The answer cut at the caller's output length: 4 of 32 bytes.
    let mut a = Arg::<32>::new().u64(0, 4096).u64(16, DOMAIN_VRAM);
    let (st, written) = call_sized(h, GEM_CREATE, &mut a, 32, 4);
    c.st("GEM_CREATE(4 KiB, VRAM), 4 bytes out", st, STATUS_SUCCESS)?;
    c.eq("the bytes written", written as u64, 4)?;
    c.eq("its handle", a.get32(0).into(), 2)?;
    c.eq("the rest untouched (domains)", a.get64(16), DOMAIN_VRAM)?;
    let h2 = a.get32(0);
    let mut a = Arg::<32>::new().u64(0, 4096).u64(16, DOMAIN_GTT).u64(24, 1 << 40);
    c.st("GEM_CREATE with an unknown flag", call(h, GEM_CREATE, &mut a), STATUS_INVALID_PARAMETER)?;
    let mut a = Arg::<32>::new().u64(0, 4096).u64(16, 0x100);
    c.st(
        "GEM_CREATE with an unknown domain",
        call(h, GEM_CREATE, &mut a),
        STATUS_INVALID_PARAMETER,
    )?;
    let (st, offset) = mmap_offset(h, bo);
    c.st("GEM_MMAP", st, STATUS_SUCCESS)?;
    c.st("GEM_MMAP of handle 9", mmap_offset(h, 9).0, STATUS_NOT_FOUND)?;
    let (st, p) = map(h, offset, BO_SIZE as u64);
    c.st("GALA_GPU_MMAP(the object)", st, STATUS_SUCCESS)?;
    c.ok("its address", p != 0, 0)?;
    // SAFETY: a 64 KiB view of the object.
    unsafe {
        let w = p as *mut u32;
        w.write_volatile(0x1234_5678);
        w.add(LAST_WORD).write_volatile(0x9abc_def0);
    }
    let (st, q) = map(h, offset, 4096);
    c.st("GALA_GPU_MMAP(the object) again", st, STATUS_SUCCESS)?;
    // SAFETY: a 4 KiB view of the same object.
    let first = unsafe { (q as *const u32).read_volatile() };
    c.eq("the first word, through the second view", first.into(), 0x1234_5678)?;
    c.st("NtUnmapViewOfSection(the second view)", unmap_view(q), STATUS_SUCCESS)?;
    c.st(
        "GALA_GPU_MMAP(past the end)",
        map(h, offset, BO_SIZE as u64 + 4096).0,
        STATUS_INVALID_PARAMETER,
    )?;
    c.st("GALA_GPU_MMAP(no object's offset)", map(h, 4096, 4096).0, STATUS_INVALID_PARAMETER)?;
    let mut cl = Arg::<8>::new().u32(0, h2);
    c.st("GEM_CLOSE(the VRAM object)", call(h, GEM_CLOSE, &mut cl), STATUS_SUCCESS)?;
    c.st("GEM_CLOSE(it again)", call(h, GEM_CLOSE, &mut cl), STATUS_INVALID_PARAMETER)?;
    let (st, again) = create(h, 4096, DOMAIN_VRAM);
    c.st("GEM_CREATE(4 KiB, VRAM) again", st, STATUS_SUCCESS)?;
    c.eq("its handle (the lowest free)", again.into(), 2)?;
    // SAFETY: one thread.
    unsafe { BO = (bo, offset) };
    say!(
        "gpu_test: buffer objects: handles from 1, two views of one, the lowest free handle again"
    );
    Ok(())
}

fn vm(c: &Checks) -> Result<(), u32> {
    let h = gpu();
    // SAFETY: one thread.
    let bo = unsafe { BO.0 };
    let s = BO_SIZE as u64;
    c.st("GEM_VA MAP(64 KiB at 0x400000)", va(h, bo, VA_OP_MAP, IB_VA, s), STATUS_SUCCESS)?;
    let e = STATUS_INVALID_PARAMETER;
    c.st("GEM_VA MAP(overlapping it)", va(h, bo, VA_OP_MAP, IB_VA + 4096, 4096), e)?;
    c.st("GEM_VA MAP(the reserved bottom)", va(h, bo, VA_OP_MAP, 0x1000, 4096), e)?;
    c.st("GEM_VA MAP(not page aligned)", va(h, bo, VA_OP_MAP, 0x80_0800, 4096), e)?;
    c.st("GEM_VA MAP(past the object)", va(h, bo, VA_OP_MAP, 0x80_0000, s + 4096), e)?;
    c.st("GEM_VA MAP(in the hole)", va(h, bo, VA_OP_MAP, 0x8000_0000_0000, 4096), e)?;
    c.st("GEM_VA MAP(handle 9)", va(h, 9, VA_OP_MAP, 0x80_0000, 4096), STATUS_NOT_FOUND)?;
    let st = va(h, bo, VA_OP_UNMAP, IB_VA + 4096, 4096);
    c.st("GEM_VA UNMAP(not where it starts)", st, STATUS_NOT_FOUND)?;
    c.st("GEM_VA MAP(a second range)", va(h, bo, VA_OP_MAP, 0x80_0000, 4096), STATUS_SUCCESS)?;
    c.st("GEM_VA UNMAP(it)", va(h, bo, VA_OP_UNMAP, 0x80_0000, 4096), STATUS_SUCCESS)?;
    c.st("GEM_VA CLEAR(an empty range)", va(h, 0, VA_OP_CLEAR, 0x90_0000, 4096), STATUS_SUCCESS)?;
    c.st("GEM_VA op 9", va(h, bo, 9, 0x80_0000, 4096), e)?;
    say!("gpu_test: GPU addresses: a mapping and amdgpu's refusals");
    Ok(())
}

/// The context and the sync object the submissions signal.
static mut CTX_SYNC: (u32, u32) = (0, 0);

extern "system" fn apc(_: usize, _: usize, _: usize) {}

fn cs(c: &Checks) -> Result<(), u32> {
    let h = gpu();
    let mut a = Arg::<16>::new().u32(0, CTX_ALLOC);
    c.st("CTX ALLOC", call(h, CTX, &mut a), STATUS_SUCCESS)?;
    let ctx = a.get32(0);
    c.eq("ctx_id", ctx.into(), 1)?;
    let (st, sync) = syncobj_create(h, 0);
    c.st("SYNCOBJ_CREATE", st, STATUS_SUCCESS)?;
    c.eq("its handle", sync.into(), 1)?;
    let st = syncobj_wait(h, sync, 0, WAIT_ALL);
    c.st("SYNCOBJ_WAIT(no fence yet)", st, STATUS_INVALID_PARAMETER)?;
    let st = syncobj_wait(h, sync, now_ns(), WAIT_ALL | WAIT_FOR_SUBMIT);
    c.st("SYNCOBJ_WAIT(no fence yet, WAIT_FOR_SUBMIT, now)", st, STATUS_IO_TIMEOUT)?;
    // A deadline 100 ms ahead: the call waits that long, then times out.
    let start = now_ns();
    let st = syncobj_wait(h, sync, start + 100_000_000, WAIT_ALL | WAIT_FOR_SUBMIT);
    let waited = now_ns() - start;
    c.st("SYNCOBJ_WAIT(WAIT_FOR_SUBMIT, 100 ms)", st, STATUS_IO_TIMEOUT)?;
    c.ok("it waited the 100 ms", waited >= 100_000_000, waited as u64)?;
    // A user APC ends the wait (EINTR's place); the deadline is 10 s.
    let st = queue_apc(CURRENT_THREAD, apc, 0, 0, 0);
    c.st("NtQueueApcThread", st, STATUS_SUCCESS)?;
    let st = syncobj_wait(h, sync, now_ns() + 10_000_000_000, WAIT_ALL | WAIT_FOR_SUBMIT);
    c.st("SYNCOBJ_WAIT with a user APC queued", st, STATUS_USER_APC)?;
    let (st, seq) = submit(h, ctx, IB_VA, sync);
    c.st("CS(one compute IB, a sync object out)", st, STATUS_SUCCESS)?;
    c.eq("its sequence number", seq, 1)?;
    let st = syncobj_wait(h, sync, now_ns() + 1_000_000_000, WAIT_ALL);
    c.st("SYNCOBJ_WAIT(its fence)", st, STATUS_SUCCESS)?;
    let mut w = Arg::<32>::new()
        .u64(0, seq)
        .u64(8, (now_ns() + 1_000_000_000) as u64)
        .u32(16, HW_IP_COMPUTE)
        .u32(28, ctx);
    c.st("WAIT_CS", call(h, WAIT_CS, &mut w), STATUS_SUCCESS)?;
    c.eq("WAIT_CS's status (0: signalled)", w.get64(0), 0)?;
    let mut w = Arg::<32>::new().u64(0, seq + 1).u32(16, HW_IP_COMPUTE).u32(28, ctx);
    c.st("WAIT_CS(not submitted)", call(h, WAIT_CS, &mut w), STATUS_INVALID_PARAMETER)?;
    let (st, seq) = submit(h, ctx, IB_VA, sync);
    c.st("CS again", st, STATUS_SUCCESS)?;
    c.eq("its sequence number", seq, 2)?;
    let e = STATUS_INVALID_PARAMETER;
    c.st("CS(context 9)", submit(h, 9, IB_VA, sync).0, e)?;
    c.st("CS(an IB outside every mapping)", submit(h, ctx, 0x2000_0000, sync).0, e)?;
    c.st("CS(sync object 9 out)", submit(h, ctx, IB_VA, 9).0, e)?;
    let mut none = Arg::<24>::new().u32(0, ctx);
    c.st("CS(no chunks)", call(h, CS, &mut none), e)?;
    let mut f = Arg::<16>::new().u32(0, CTX_FREE).u32(8, 9);
    c.st("CTX FREE(9)", call(h, CTX, &mut f), e)?;
    // SAFETY: one thread.
    unsafe { CTX_SYNC = (ctx, sync) };
    say!("gpu_test: a submission signalled its sync object; the waits before it timed out");
    Ok(())
}

fn syncobjs(c: &Checks) -> Result<(), u32> {
    let h = gpu();
    let (st, s) = syncobj_create(h, 1);
    c.st("SYNCOBJ_CREATE(SIGNALED)", st, STATUS_SUCCESS)?;
    c.st("SYNCOBJ_WAIT(it, now)", syncobj_wait(h, s, 0, WAIT_ALL), STATUS_SUCCESS)?;
    let (_, t) = syncobj_create(h, 0);
    let (handles, mut points) = ([t], [5u64]);
    let mut ts =
        Arg::<24>::new().u64(0, handles.as_ptr() as u64).u64(8, points.as_ptr() as u64).u32(16, 1);
    c.st("SYNCOBJ_TIMELINE_SIGNAL(5)", call(h, SYNCOBJ_TIMELINE_SIGNAL, &mut ts), STATUS_SUCCESS)?;
    points[0] = 0;
    let mut tq = Arg::<24>::new()
        .u64(0, handles.as_ptr() as u64)
        .u64(8, points.as_mut_ptr() as u64)
        .u32(16, 1);
    c.st("SYNCOBJ_QUERY", call(h, SYNCOBJ_QUERY, &mut tq), STATUS_SUCCESS)?;
    c.eq("its point", points[0], 5)?;
    let mut d = Arg::<8>::new().u32(0, 9);
    c.st("SYNCOBJ_DESTROY(9)", call(h, SYNCOBJ_DESTROY, &mut d), STATUS_INVALID_PARAMETER)?;
    let mut d = Arg::<8>::new().u32(0, s);
    c.st("SYNCOBJ_DESTROY(the signalled one)", call(h, SYNCOBJ_DESTROY, &mut d), STATUS_SUCCESS)?;
    let nine = [9u32];
    let mut sa = Arg::<16>::new().u64(0, nine.as_ptr() as u64).u32(8, 1);
    c.st("SYNCOBJ_SIGNAL(9)", call(h, SYNCOBJ_SIGNAL, &mut sa), STATUS_NOT_FOUND)?;
    say!("gpu_test: sync objects: signalled, a timeline at 5, no object refused");
    Ok(())
}

fn gang(c: &Checks) -> Result<(), u32> {
    let h = gpu();
    // SAFETY: one thread.
    let (ctx, _) = unsafe { CTX_SYNC };
    let (_, s) = syncobj_create(h, 0);
    const C: u32 = HW_IP_COMPUTE;
    const G: u32 = HW_IP_GFX;
    let (st, seq) = submit_gang(h, ctx, IB_VA, &[(C, 0), (C, 1)], s);
    c.st("CS(compute rings 0 and 1)", st, STATUS_SUCCESS)?;
    c.eq("its sequence number (ring 1's: the last IB's ring leads)", seq, 1)?;
    c.st("SYNCOBJ_WAIT(its sync object)", syncobj_wait(h, s, 0, WAIT_ALL), STATUS_SUCCESS)?;
    c.st("WAIT_CS(ring 1, it)", wait_cs(h, ctx, C, 1, seq), STATUS_SUCCESS)?;
    let e = STATUS_INVALID_PARAMETER;
    c.st("WAIT_CS(ring 0, 3: the gang gave ring 0 none)", wait_cs(h, ctx, C, 0, 3), e)?;
    let (st, seq) = submit_gang(h, ctx, IB_VA, &[(G, 0), (C, 0)], s);
    c.st("CS(the graphics ring, then compute ring 0)", st, STATUS_SUCCESS)?;
    c.eq("its sequence number (compute ring 0's)", seq, 3)?;
    c.st("WAIT_CS(the graphics ring, 1)", wait_cs(h, ctx, G, 0, 1), e)?;
    let five = [(G, 0), (C, 0), (C, 1), (C, 2), (C, 3)];
    c.st("CS(five rings)", submit_gang(h, ctx, IB_VA, &five, s).0, e)?;
    let mut rings = [(C, 0); MAX_TEST_IBS];
    let (st, seq) = submit_gang(h, ctx, IB_VA, &rings[..125], s);
    c.st("CS(125 IBs on compute ring 0: MAX_IBS)", st, STATUS_SUCCESS)?;
    c.eq("its sequence number", seq, 4)?;
    c.st("CS(126 IBs on compute ring 0)", submit_gang(h, ctx, IB_VA, &rings, s).0, e)?;
    rings[125] = (G, 0);
    let (st, seq) = submit_gang(h, ctx, IB_VA, &rings, s);
    c.st("CS(125 IBs on compute ring 0, one on the graphics ring)", st, STATUS_SUCCESS)?;
    c.eq("its sequence number (the graphics ring's)", seq, 1)?;
    say!(
        "gpu_test: a submission to more than one ring: the last IB's ring leads, 4 rings and MAX_IBS at most"
    );
    Ok(())
}

fn va_syncobjs(c: &Checks) -> Result<(), u32> {
    let h = gpu();
    // SAFETY: one thread.
    let ((bo, _), (_, sync)) = unsafe { (BO, CTX_SYNC) };
    let (st, t) = syncobj_create(h, 0);
    c.st("SYNCOBJ_CREATE(the mappings' timeline)", st, STATUS_SUCCESS)?;
    let (_, b) = syncobj_create(h, 0);
    let (_, d) = syncobj_create(h, 0);
    let (_, empty) = syncobj_create(h, 0);
    let (map_, unmap_) = (VA_OP_MAP, VA_OP_UNMAP);
    let st = va_sync(h, bo, map_, 0, 0xa0_0000, (t, 3), (0, 0));
    c.st("GEM_VA MAP(out: the timeline at point 3)", st, STATUS_SUCCESS)?;
    c.eq("its point", query_point(h, t).1, 3)?;
    let (handles, points) = ([t], [3u64]);
    let mut tw = Arg::<48>::new()
        .u64(0, handles.as_ptr() as u64)
        .u64(8, points.as_ptr() as u64)
        .u32(24, 1)
        .u32(28, WAIT_ALL);
    let st = call(h, SYNCOBJ_TIMELINE_WAIT, &mut tw);
    c.st("SYNCOBJ_TIMELINE_WAIT(point 3, now)", st, STATUS_SUCCESS)?;
    let e = STATUS_INVALID_PARAMETER;
    let st = va_sync(h, bo, map_, 0, 0xa0_0000, (t, 5), (0, 0));
    c.st("GEM_VA MAP(overlapping it, out: point 5)", st, e)?;
    c.eq("its point (a refused mapping signals nothing)", query_point(h, t).1, 3)?;
    let st = va_sync(h, bo, unmap_, 0, 0xa0_0000, (t, 4), (0, 0));
    c.st("GEM_VA UNMAP(out: point 4)", st, STATUS_SUCCESS)?;
    c.eq("its point", query_point(h, t).1, 4)?;
    let st = va_sync(h, bo, map_, 0, 0xa1_0000, (b, 0), (0, 0));
    c.st("GEM_VA MAP(out: a binary sync object)", st, STATUS_SUCCESS)?;
    c.st("SYNCOBJ_WAIT(it, now)", syncobj_wait(h, b, 0, WAIT_ALL), STATUS_SUCCESS)?;
    let st = va_sync(h, bo, map_, VM_DELAY_UPDATE, 0xa2_0000, (d, 0), (0, 0));
    c.st("GEM_VA MAP(DELAY_UPDATE, out: a fresh sync object)", st, STATUS_SUCCESS)?;
    c.st("SYNCOBJ_WAIT(it: no update, no fence)", syncobj_wait(h, d, 0, WAIT_ALL), e)?;
    let st = va_sync(h, bo, map_, 0, 0xa3_0000, (9, 0), (0, 0));
    c.st("GEM_VA MAP(out: sync object 9)", st, STATUS_NOT_FOUND)?;
    let st = va_sync(h, bo, map_, 0, 0xa3_0000, (0, 0), (0, 0));
    c.st("GEM_VA MAP(the same range: nothing was mapped)", st, STATUS_SUCCESS)?;
    let ins = [sync, b];
    let st = va_sync(h, bo, map_, 0, 0xa4_0000, (0, 0), (ins.as_ptr() as u64, 2));
    c.st("GEM_VA MAP(in: two signalled sync objects)", st, STATUS_SUCCESS)?;
    for (what, handle, want) in [
        ("GEM_VA MAP(in: handle 0)", 0, e),
        ("GEM_VA MAP(in: sync object 9)", 9, STATUS_NOT_FOUND),
        ("GEM_VA MAP(in: a sync object with no fence)", empty, e),
    ] {
        let ins = [handle];
        c.st(what, va_sync(h, bo, map_, 0, 0xa5_0000, (0, 0), (ins.as_ptr() as u64, 1)), want)?;
    }
    let st = va_sync(h, bo, map_, 0, 0xa5_0000, (0, 0), (8, 1));
    c.st("GEM_VA MAP(in: an unreadable array)", st, STATUS_ACCESS_VIOLATION)?;
    let st = va_sync(h, bo, map_, 0, 0xa5_0000, (0, 0), (0, 0));
    c.st("GEM_VA MAP(the same range: nothing was mapped)", st, STATUS_SUCCESS)?;
    say!("gpu_test: GEM_VA's sync objects: a timeline point and a fence out, inputs checked");
    Ok(())
}

fn eventfds(c: &Checks) -> Result<(), u32> {
    let h = gpu();
    // SAFETY: one thread.
    let (ctx, _) = unsafe { CTX_SYNC };
    // A synchronization event: a wait that finds it set resets it, as a
    // read of an eventfd takes its count.
    let (st, ev) = create_event(EVENT_ALL_ACCESS, 1, false);
    c.st("NtCreateEvent", st, STATUS_SUCCESS)?;
    let ev = ev.0;
    let set = || wait(Handle(ev), Some(0));
    let (_, sig) = syncobj_create(h, 1);
    let (_, t) = syncobj_create(h, 0);
    let (_, b) = syncobj_create(h, 0);
    c.st("SYNCOBJ_EVENTFD(a signalled sync object)", watch(h, sig, 0, 0, ev, 0), STATUS_SUCCESS)?;
    c.st("the event: set", set(), STATUS_SUCCESS)?;
    c.st("SYNCOBJ_EVENTFD(a timeline at point 2)", watch(h, t, 0, 2, ev, 0), STATUS_SUCCESS)?;
    c.st("the event, before", set(), STATUS_TIMEOUT)?;
    c.st("SYNCOBJ_TIMELINE_SIGNAL(point 1)", timeline_signal(h, t, 1), STATUS_SUCCESS)?;
    c.st("the event, at point 1", set(), STATUS_TIMEOUT)?;
    c.st("SYNCOBJ_TIMELINE_SIGNAL(point 2)", timeline_signal(h, t, 2), STATUS_SUCCESS)?;
    c.st("the event, at point 2: set", set(), STATUS_SUCCESS)?;
    let st = watch(h, t, WAIT_AVAILABLE, 3, ev, 0);
    c.st("SYNCOBJ_EVENTFD(WAIT_AVAILABLE, point 3)", st, STATUS_SUCCESS)?;
    c.st("SYNCOBJ_TIMELINE_SIGNAL(point 3)", timeline_signal(h, t, 3), STATUS_SUCCESS)?;
    c.st("the event: set", set(), STATUS_SUCCESS)?;
    c.st("SYNCOBJ_EVENTFD(an empty binary sync object)", watch(h, b, 0, 0, ev, 0), STATUS_SUCCESS)?;
    c.st("the event, before", set(), STATUS_TIMEOUT)?;
    c.st("CS(signalling it)", submit(h, ctx, IB_VA, b).0, STATUS_SUCCESS)?;
    c.st("the event: set", set(), STATUS_SUCCESS)?;
    c.st("CS(signalling it again)", submit(h, ctx, IB_VA, b).0, STATUS_SUCCESS)?;
    c.st("the event (each fires once)", set(), STATUS_TIMEOUT)?;
    let e = STATUS_INVALID_PARAMETER;
    c.st("SYNCOBJ_EVENTFD(an unknown flag)", watch(h, b, 1, 0, ev, 0), e)?;
    c.st("SYNCOBJ_EVENTFD(pad not zero)", watch(h, b, 0, 0, ev, 1), e)?;
    c.st("SYNCOBJ_EVENTFD(sync object 99)", watch(h, 99, 0, 0, ev, 0), STATUS_NOT_FOUND)?;
    c.st("SYNCOBJ_EVENTFD(no handle)", watch(h, b, 0, 0, 0x7ff0, 0), STATUS_INVALID_HANDLE)?;
    c.st("SYNCOBJ_EVENTFD(the device's handle: no event)", watch(h, b, 0, 0, h, 0), e)?;
    let mut weak = 0usize;
    // SAFETY: the current process's pseudo-handles; `weak` receives the
    // new handle.
    let ok = unsafe {
        DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &mut weak, SYNCHRONIZE, 0, 0)
    };
    c.ok("DuplicateHandle(the event, SYNCHRONIZE only)", ok != 0, 0)?;
    let st = watch(h, b, 0, 0, weak, 0);
    c.st("SYNCOBJ_EVENTFD(an event handle without EVENT_MODIFY_STATE)", st, STATUS_ACCESS_DENIED)?;
    c.st("NtClose(it)", close(Handle(weak)), STATUS_SUCCESS)?;
    c.st("NtClose(the event)", close(Handle(ev)), STATUS_SUCCESS)?;
    say!("gpu_test: SYNCOBJ_EVENTFD: an event set once when the point signals");
    Ok(())
}

/// The exports the child gets: the buffer's section and the sync object.
struct Exports {
    section: usize,
    syncobj: usize,
    view: usize,
}

fn handles(c: &Checks) -> Result<Exports, u32> {
    let h = gpu();
    // SAFETY: one thread.
    let ((bo, _), (_, sync)) = unsafe { (BO, CTX_SYNC) };
    // Without DRM_CLOEXEC the section handle is inheritable.
    let mut ph = Arg::<12>::new().u32(0, bo).u32(4, DRM_RDWR);
    c.st("PRIME_HANDLE_TO_FD", call(h, PRIME_HANDLE_TO_FD, &mut ph), STATUS_SUCCESS)?;
    let section = ph.get32(8) as usize;
    let (st, _, size) = query_section(Handle(section));
    c.st("NtQuerySection(the export)", st, STATUS_SUCCESS)?;
    c.eq("its size", size, BO_SIZE as u64)?;
    let (st, view, _) = map_view(Handle(section), 0, BO_SIZE, PAGE_READWRITE);
    c.st("NtMapViewOfSection(the export)", st, STATUS_SUCCESS)?;
    // SAFETY: a 64 KiB view of the object.
    let last = unsafe { (view as *const u32).add(LAST_WORD).read_volatile() };
    c.eq("the last word, through the section", last.into(), 0x9abc_def0)?;
    let mut imp = Arg::<12>::new().u32(8, section as u32);
    c.st("PRIME_FD_TO_HANDLE(it)", call(h, PRIME_FD_TO_HANDLE, &mut imp), STATUS_SUCCESS)?;
    c.eq("the same handle", imp.get32(0).into(), bo.into())?;
    let mut imp = Arg::<12>::new().u32(8, 0x7ff0);
    c.st(
        "PRIME_FD_TO_HANDLE(no handle)",
        call(h, PRIME_FD_TO_HANDLE, &mut imp),
        STATUS_INVALID_HANDLE,
    )?;
    let mut imp = Arg::<12>::new().u32(8, h as u32);
    let st = call(h, PRIME_FD_TO_HANDLE, &mut imp);
    c.st("PRIME_FD_TO_HANDLE(the device's handle)", st, STATUS_INVALID_PARAMETER)?;
    let mut cloexec = Arg::<12>::new().u32(0, bo).u32(4, DRM_CLOEXEC | DRM_RDWR);
    c.st("PRIME_HANDLE_TO_FD(CLOEXEC)", call(h, PRIME_HANDLE_TO_FD, &mut cloexec), STATUS_SUCCESS)?;
    c.st("NtClose(it)", close(Handle(cloexec.get32(8) as usize)), STATUS_SUCCESS)?;
    let mut sh = Arg::<24>::new().u32(0, sync);
    c.st("SYNCOBJ_HANDLE_TO_FD", call(h, SYNCOBJ_HANDLE_TO_FD, &mut sh), STATUS_SUCCESS)?;
    let syncobj = sh.get32(8) as usize;
    let st = wait(Handle(syncobj), Some(0));
    c.st("NtWaitForSingleObject(the sync object)", st, STATUS_OBJECT_TYPE_MISMATCH)?;
    let mut sf = Arg::<24>::new().u32(0, sync).u32(4, EXPORT_SYNC_FILE);
    c.st(
        "SYNCOBJ_HANDLE_TO_FD(EXPORT_SYNC_FILE)",
        call(h, SYNCOBJ_HANDLE_TO_FD, &mut sf),
        STATUS_SUCCESS,
    )?;
    let file = sf.get32(8);
    let (_, fresh) = syncobj_create(h, 0);
    let mut si = Arg::<24>::new().u32(0, fresh).u32(4, 1).u32(8, file);
    c.st(
        "SYNCOBJ_FD_TO_HANDLE(IMPORT_SYNC_FILE)",
        call(h, SYNCOBJ_FD_TO_HANDLE, &mut si),
        STATUS_SUCCESS,
    )?;
    c.st("SYNCOBJ_WAIT(the imported fence)", syncobj_wait(h, fresh, 0, WAIT_ALL), STATUS_SUCCESS)?;
    c.st("NtClose(the sync file)", close(Handle(file as usize)), STATUS_SUCCESS)?;
    say!("gpu_test: handles: a buffer as a section, a sync object, a sync file");
    Ok(Exports { section, syncobj, view })
}

/// `C:\gala\gala.exe gpu`, which lists this open (the scenario checks
/// its line).
fn gala_gpu(c: &Checks) -> Result<(), u32> {
    let app: [u16; 18] = wide_z("C:\\gala\\gala.exe");
    let mut line: [u16; 32] = wide_z("gala.exe gpu");
    let child = spawn(c, &app, &mut line, false)?;
    finish(c, &child, 0)
}

/// A process started suspended, ended and closed when dropped.
struct Child(ProcessInformation);

impl Drop for Child {
    fn drop(&mut self) {
        // SAFETY: the handles CreateProcessW gave.
        unsafe {
            TerminateProcess(self.0.process, 1);
            CloseHandle(self.0.process);
            CloseHandle(self.0.thread);
        }
    }
}

fn spawn(c: &Checks, app: &[u16], line: &mut [u16], inherit: bool) -> Result<Child, u32> {
    let mut info = ProcessInformation {
        process: core::ptr::null_mut(),
        thread: core::ptr::null_mut(),
        process_id: 0,
        thread_id: 0,
    };
    let startup = StartupInfo { cb: 104, rest: [0; 100] };
    // SAFETY: NUL-terminated strings; documented arguments.
    let created = unsafe {
        CreateProcessW(
            app.as_ptr(),
            line.as_mut_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            i32::from(inherit),
            4, // CREATE_SUSPENDED
            core::ptr::null(),
            core::ptr::null(),
            &startup,
            &mut info,
        )
    };
    c.ok("CreateProcessW", created != 0, unsafe { GetLastError() }.into())?;
    Ok(Child(info))
}

fn finish(c: &Checks, child: &Child, want: u32) -> Result<(), u32> {
    let mut code = 0;
    // SAFETY: the child's handles.
    unsafe {
        c.eq("ResumeThread", ResumeThread(child.0.thread).into(), 1)?;
        c.eq("the child's end", WaitForSingleObject(child.0.process, 60_000).into(), 0)?;
        c.ok("GetExitCodeProcess", GetExitCodeProcess(child.0.process, &mut code) != 0, 0)?;
    }
    c.eq("the child's exit status", code.into(), want.into())
}

fn hex(out: &mut [u16], at: usize, v: u64) -> usize {
    let mut i = at;
    for shift in (0..16).rev() {
        let d = (v >> (shift * 4)) & 0xf;
        out[i] = u16::from(b"0123456789abcdef"[d as usize]);
        i += 1;
    }
    i
}

fn another_process(c: &Checks, e: &Exports) -> Result<(), u32> {
    // SAFETY: one thread.
    let ((bo, offset), (_, sync)) = unsafe { (BO, CTX_SYNC) };
    let mut app = [0u16; 260];
    // SAFETY: a buffer of 260.
    let n = unsafe { GetModuleFileNameW(core::ptr::null_mut(), app.as_mut_ptr(), 260) } as usize;
    c.ok("GetModuleFileNameW", n > 0 && n < 200, n as u64)?;
    // `gpu_test child <section> <bo> <syncobj> <offset>`, hexadecimal.
    let mut line = [0u16; 400];
    let head: [u16; 15] = wide_z("gpu_test child");
    line[..14].copy_from_slice(&head[..14]);
    let mut at = 14;
    for v in [e.section as u64, bo.into(), sync.into(), offset] {
        line[at] = u16::from(b' ');
        at = hex(&mut line, at + 1, v);
    }
    let child = spawn(c, &app[..n + 1], &mut line, true)?;
    // The sync object goes by a handle duplicated into the child, its
    // value in the shared buffer's second word.
    let mut theirs = 0usize;
    // SAFETY: our handle into the child's table, which CreateProcessW gave.
    let ok = unsafe {
        DuplicateHandle(GetCurrentProcess(), e.syncobj, child.0.process, &mut theirs, 0, 0, 2)
    };
    c.ok("DuplicateHandle(the sync object, into the child)", ok != 0, 0)?;
    // SAFETY: the 64 KiB view of the object.
    unsafe { (e.view as *mut u32).add(SECTION_HANDLE_WORD).write_volatile(theirs as u32) };
    finish(c, &child, 0)?;
    say!("gpu_test: another process saw none of this open's objects, and the two it was given");
    Ok(())
}

fn parent() -> Result<(), u32> {
    let c = Checks;
    device(&c)?;
    version(&c)?;
    info(&c)?;
    gem(&c)?;
    vm(&c)?;
    cs(&c)?;
    syncobjs(&c)?;
    gang(&c)?;
    va_syncobjs(&c)?;
    eventfds(&c)?;
    let e = handles(&c)?;
    gala_gpu(&c)?;
    another_process(&c, &e)?;
    c.st("NtUnmapViewOfSection", unmap_view(e.view), STATUS_SUCCESS)?;
    c.st("NtClose(the section)", close(Handle(e.section)), STATUS_SUCCESS)?;
    c.st("NtClose(the sync object)", close(Handle(e.syncobj)), STATUS_SUCCESS)?;
    c.st("NtClose(the device)", close(Handle(gpu())), STATUS_SUCCESS)?;
    Ok(())
}

// ---- the child ------------------------------------------------------------

fn child(args: [u64; 4]) -> Result<(), u32> {
    let c = Checks;
    let [section, bo, sync, offset] = args;
    let (bo, sync) = (bo as u32, sync as u32);
    let (st, mine) = open_nt(&wide!("\\Device\\Gpu0"));
    c.st("its own open", st, STATUS_SUCCESS)?;
    // The parent's numbers name nothing in this open.
    c.st("GEM_MMAP(the parent's handle)", mmap_offset(mine, bo).0, STATUS_NOT_FOUND)?;
    c.st("GALA_GPU_MMAP(the parent's offset)", map(mine, offset, 4096).0, STATUS_ACCESS_DENIED)?;
    let mut cl = Arg::<8>::new().u32(0, bo);
    c.st(
        "GEM_CLOSE(the parent's handle)",
        call(mine, GEM_CLOSE, &mut cl),
        STATUS_INVALID_PARAMETER,
    )?;
    c.st(
        "GEM_VA MAP(the parent's handle)",
        va(mine, bo, VA_OP_MAP, IB_VA, 4096),
        STATUS_NOT_FOUND,
    )?;
    let st = syncobj_wait(mine, sync, 0, WAIT_ALL);
    c.st("SYNCOBJ_WAIT(the parent's handle)", st, STATUS_NOT_FOUND)?;
    // The buffer, by the inherited section handle.
    let mut imp = Arg::<12>::new().u32(8, section as u32);
    c.st(
        "PRIME_FD_TO_HANDLE(the inherited section)",
        call(mine, PRIME_FD_TO_HANDLE, &mut imp),
        STATUS_SUCCESS,
    )?;
    let h = imp.get32(0);
    c.eq("its handle", h.into(), 1)?;
    let (st, o) = mmap_offset(mine, h);
    c.st("GEM_MMAP(it)", st, STATUS_SUCCESS)?;
    let (st, p) = map(mine, o, BO_SIZE as u64);
    c.st("GALA_GPU_MMAP(it)", st, STATUS_SUCCESS)?;
    // SAFETY: a 64 KiB view of the object.
    let (last, theirs) = unsafe {
        let w = p as *const u32;
        (w.add(LAST_WORD).read_volatile(), w.add(SECTION_HANDLE_WORD).read_volatile())
    };
    c.eq("the last word the parent wrote", last.into(), 0x9abc_def0)?;
    // The sync object, by the handle the parent duplicated in.
    let mut si = Arg::<24>::new().u32(8, theirs);
    c.st(
        "SYNCOBJ_FD_TO_HANDLE(the duplicated handle)",
        call(mine, SYNCOBJ_FD_TO_HANDLE, &mut si),
        STATUS_SUCCESS,
    )?;
    c.st("SYNCOBJ_WAIT(it)", syncobj_wait(mine, si.get32(0), 0, WAIT_ALL), STATUS_SUCCESS)?;
    c.st("NtClose(its open)", close(Handle(mine)), STATUS_SUCCESS)?;
    say!(
        "gpu_test child: its own open names none of the parent's objects; the buffer and sync object passed to it cross"
    );
    Ok(())
}

/// Whether the command line's first argument is `hang`.
fn is_hang() -> bool {
    // SAFETY: the process's command line, NUL-terminated.
    let line = unsafe {
        let p = GetCommandLineW();
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(p, n)
    };
    let mut words = line.split(|&c| c == u16::from(b' ')).filter(|w| !w.is_empty()).skip(1);
    words.next() == Some(&wide!("hang")[..])
}

/// The command line's words after the program's name: `child` and four
/// hexadecimal numbers, or nothing.
fn child_args() -> Option<[u64; 4]> {
    // SAFETY: the process's command line, NUL-terminated.
    let line = unsafe {
        let p = GetCommandLineW();
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(p, n)
    };
    let mut words = line.split(|&c| c == u16::from(b' ')).filter(|w| !w.is_empty()).skip(1);
    let first = words.next()?;
    if first != &wide!("child")[..] {
        return None;
    }
    let mut out = [0u64; 4];
    for v in out.iter_mut() {
        for &d in words.next()? {
            *v = *v << 4 | (d as u8 as char).to_digit(16)? as u64;
        }
    }
    Some(out)
}

/// `hang`: GPU handles held while the process waits for ever.
fn hang() -> u32 {
    let (st, h) = open_nt(&wide!("\\Device\\Gpu0"));
    if st != STATUS_SUCCESS {
        return 1;
    }
    let (_, bo) = create(h, BO_SIZE as u64, DOMAIN_GTT);
    let mut ph = Arg::<12>::new().u32(0, bo).u32(4, DRM_CLOEXEC | DRM_RDWR);
    let (_, sync) = syncobj_create(h, 1);
    let mut sh = Arg::<24>::new().u32(0, sync);
    if call(h, PRIME_HANDLE_TO_FD, &mut ph) != 0 || call(h, SYNCOBJ_HANDLE_TO_FD, &mut sh) != 0 {
        return 2;
    }
    print("gpu_test: waiting, with an open, a buffer and a sync object\r\n");
    loop {
        delay(-10_000_000_000);
    }
}

fn main() -> u32 {
    if !on_gala() {
        print("gpu_test: skipped (Windows has no \\\\.\\Gpu0: the interface is gala's)\r\n");
        return 0;
    }
    if is_hang() {
        return hang();
    }
    let (r, ok) = match child_args() {
        Some(args) => {
            // SAFETY: before anything else reads it.
            unsafe { WHO = "gpu_test child" };
            (child(args), "gpu_test child: ok\r\n")
        }
        None => (parent(), "gpu_test: ok\r\n"),
    };
    match r {
        Ok(()) => {
            print(ok);
            0
        }
        Err(line) => line,
    }
}

entry!(main);
