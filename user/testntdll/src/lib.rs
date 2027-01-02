//! A minimal stand-in for ntdll.dll, for testing the kernel's side of
//! process startup (written from the documented contract, Windows
//! Internals): the initial thread of a process starts at
//! `LdrInitializeThunk(Context, NtdllBase)`, where `Context` holds the
//! thread's real start; once user-mode initialization is done, the thunk
//! resumes that context with `NtContinue`.
//!
//! This one records that it ran (`GalaTestNtdllState`, which
//! `startup_test` reads), binds the executable's imports and continues. It
//! also has a small loader (LdrLoadDll and friends: DLLs from the
//! executable's directory, reference counted), vectored exception
//! handling, the APC dispatcher, the heap API (heap.rs) and the system
//! call stubs tests use.

#![no_std]
#![allow(non_snake_case, non_upper_case_globals)]

// The architecture's parts: x64 (System32's ntdll), x86 (the 32-bit
// ntdll in SysWOW64, ARCHITECTURE "Plan: WOW64") or ARM64 (a stub that
// compiles, ROADMAP PT). First: they define the system call stub macro.
#[cfg(target_arch = "x86_64")]
#[macro_use]
#[path = "x64.rs"]
mod arch;
#[cfg(target_arch = "x86")]
#[macro_use]
#[path = "x86.rs"]
mod arch;
#[cfg(target_arch = "aarch64")]
#[macro_use]
#[path = "aarch64.rs"]
mod arch;

mod address_wait;
mod avl;
mod bitmap;
mod contexts;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod dispatch;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod ftable;
mod handled;
mod heap;
mod rtl;
#[cfg(target_arch = "x86_64")]
mod seh;
#[cfg(target_arch = "aarch64")]
#[path = "seh_arm64.rs"]
mod seh;
#[cfg(target_arch = "x86")]
#[path = "seh_x86.rs"]
mod seh;
mod strings;
mod sync;
mod tls;
mod trace;
mod unimplemented;

/// How the search for a handler went, as the kernel is given it with an
/// unhandled exception (`GalaUnhandledException`, the crash report):
///
/// - `frames`: frames unwound (for 32-bit code, SEH registrations
///   walked).
/// - `handlers`: those whose unwind data named a language handler, which
///   was asked and passed the exception on (for 32-bit code, every
///   registration names one, so the two counts are equal).
/// - `no_entry`: frames no function entry was found for, unwound by the
///   return address on the stack as Windows does. They can have no
///   handler, so a walk that asked none and found no entries says the
///   unwind data was not found, not that the code had no handler. (For
///   32-bit code it has no meaning.)
/// - `ips`, `entries`, `kept`, `no_data`, `asked`: the chain itself, the
///   first `WALK_FRAMES` frames, so the report can name the frame the
///   unwind data was missing for rather than only count it, and name the
///   function each frame is in and not only the address it would have
///   returned to. 32-bit code leaves these empty: its registration list
///   is reported from the TEB32.
/// - `ended`: why the walk stopped, which tells the stack's end from a
///   chain that derailed.
/// - `vectored`, `continued`: vectored exception handlers asked before
///   the frames, and vectored continue handlers asked after them. Each
///   was asked and none took it -- one that had would have continued
///   execution, and there would be no report -- so what the counts add
///   is that nothing registering any is a different thing from all of
///   them declining, and the frames look the same either way.
/// - `filter`: whether a top-level filter is registered. It is asked
///   after the report is written, so this says there is one, not what
///   it did.
///
/// A raise nothing handles is what Office's shared code ends a process
/// with (0xe0000002, ROADMAP OF), where which of the three it is decides
/// where to look.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Walk {
    /// Each frame the search reached, innermost first: its instruction
    /// pointer, `kept` of them filled (u64 first, so the record's layout
    /// is the same whatever the word size).
    pub ips: [u64; WALK_FRAMES],
    /// The function entry of each kept frame: the lower bound of the
    /// `.pdata` entry the frame's pc fell in, 0 where none was found
    /// (which `no_data` says too). The return addresses in `ips` are
    /// addresses the walk never comes back to, so an instrument cannot
    /// be pointed at one; a function entry is an address it can be
    /// pointed at (`watch=<module>+<offset>`, OBSERVABILITY).
    pub entries: [u64; WALK_FRAMES],
    pub frames: u32,
    pub handlers: u32,
    pub no_entry: u32,
    pub kept: u32,
    /// Bit i: no function entry was found for `ips[i]`.
    pub no_data: u32,
    /// Bit i: `ips[i]`'s handler was asked, and passed the exception on.
    pub asked: u32,
    /// Why the search stopped: `END_*`.
    pub ended: u32,
    /// Vectored exception handlers asked, before the frames.
    pub vectored: u32,
    /// Vectored continue handlers asked, after them.
    pub continued: u32,
    /// 1: a top-level filter is registered (asked after the report).
    pub filter: u32,
}

/// Frames of the walk kept in the record (the rest are counted only).
pub const WALK_FRAMES: usize = 12;

/// The walk ran to its own limit (4096 frames).
pub const END_LIMIT: u32 = 0;
/// The frame the unwind data established is not on the thread's stack.
pub const END_OFF_STACK: u32 = 1;
/// The unwound return address is 0: the stack's end.
pub const END_NO_RETURN: u32 = 2;
/// The unwound stack pointer reached the stack's base: the stack's end.
pub const END_STACK_BASE: u32 = 3;
/// No unwind data for the frame, which ends the search on ARM64.
pub const END_NO_DATA: u32 = 4;

impl Walk {
    /// Record a frame the search reached and what was found for it:
    /// `entry` is the frame's function entry, 0 where the unwind data
    /// named none.
    pub fn frame(&mut self, ip: u64, entry: u64, asked: bool) {
        let i = self.frames as usize;
        self.frames += 1;
        self.no_entry += u32::from(entry == 0);
        self.handlers += u32::from(asked);
        if i < WALK_FRAMES {
            self.ips[i] = ip;
            self.entries[i] = entry;
            self.kept = self.frames;
            if entry == 0 {
                self.no_data |= 1 << i;
            }
            if asked {
                self.asked |= 1 << i;
            }
        }
    }
}

pub use arch::*;

/// "galantdl": marks the state as written by this DLL.
const MAGIC: u64 = 0x6761_6c61_6e74_646c;

/// [magic, NtdllBase argument, Context->Rip, number of thunk calls]
#[unsafe(no_mangle)]
pub static mut GalaTestNtdllState: [u64; 4] = [0; 4];

// Numbers of the pinned build (to be verified), as in ntrt.
syscall_stubs! {
    NtClose = 0x0f, fn(h: usize);
    // gala's number until verified on the pinned build (see the kernel).
    NtCancelIoFileEx = 0x7f01, fn(h: usize, request: *mut [usize; 2], iosb: *mut [usize; 2]);
    // gala's process creation (kernel32's CreateProcess; see the kernel).
    GalaCreateProcess = 0x7f02, fn(parameters: *mut u8);
    // gala's numbers until verified on the pinned build (see the kernel).
    NtCreateNamedPipeFile = 0x7f03, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes,
        iosb: *mut [usize; 2], share: u32, disposition: u32, options: u32, kind: u32,
        read_mode: u32, completion: u32, instances: u32, inbound: u32, outbound: u32,
        timeout: *const i64
    );
    NtFsControlFile = 0x7f04, fn(
        h: usize, event: usize, apc: usize, context: usize, iosb: *mut [usize; 2], code: u32,
        input: *const u8, input_length: u32, output: *mut u8, output_length: u32
    );
    NtSetInformationObject = 0x7f05, fn(h: usize, class: u32, buffer: *const u8, length: u32);
    // The registry: 0x12, 0x13, 0x16, 0x17, 0x1d and 0x32 are long-stable on
    // x64, 0x60 is to be verified; the others are gala's numbers (see the
    // kernel).
    NtOpenKey = 0x12, fn(handle: *mut usize, access: u32, attributes: *const ObjectAttributes);
    NtEnumerateValueKey = 0x13, fn(
        h: usize, index: u32, class: u32, buf: *mut u8, len: u32, ret: *mut u32
    );
    NtQueryKey = 0x16, fn(h: usize, class: u32, buf: *mut u8, len: u32, ret: *mut u32);
    NtQueryValueKey = 0x17, fn(
        h: usize, name: *const UnicodeString, class: u32, buf: *mut u8, len: u32, ret: *mut u32
    );
    NtCreateKey = 0x1d, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes, title: u32,
        class: *const UnicodeString, options: u32, disposition: *mut u32
    );
    NtEnumerateKey = 0x32, fn(
        h: usize, index: u32, class: u32, buf: *mut u8, len: u32, ret: *mut u32
    );
    NtSetValueKey = 0x60, fn(
        h: usize, name: *const UnicodeString, title: u32, kind: u32, data: *const u8, size: u32
    );
    NtOpenKeyEx = 0x7f06, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes, options: u32
    );
    NtDeleteKey = 0x7f07, fn(h: usize);
    NtDeleteValueKey = 0x7f08, fn(h: usize, name: *const UnicodeString);
    NtFlushKey = 0x7f09, fn(h: usize);
    NtSetInformationKey = 0x7fd6, fn(h: usize, class: u32, buf: *const u8, len: u32);
    // Change notification and rename (gala's numbers, unverified).
    NtNotifyChangeKey = 0x7f25, fn(
        h: usize, event: usize, apc: usize, apc_context: usize, iosb: *mut [usize; 2],
        filter: u32, tree: u8, buffer: *mut u8, length: u32, asynchronous: u8
    );
    NtNotifyChangeMultipleKeys = 0x7f26, fn(
        h: usize, count: u32, subordinate: *const ObjectAttributes, event: usize, apc: usize,
        apc_context: usize, iosb: *mut [usize; 2], filter: u32, tree: u8, buffer: *mut u8,
        length: u32, asynchronous: u8
    );
    NtRenameKey = 0x7f27, fn(h: usize, name: *const UnicodeString);
    // Job objects (gala's numbers, unverified).
    NtCreateJobObject = 0x7f0a, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes
    );
    NtAssignProcessToJobObject = 0x7f0b, fn(job: usize, process: isize);
    NtSetInformationJobObject = 0x7f0c, fn(job: usize, class: u32, buf: *const u8, len: u32);
    NtQueryInformationJobObject = 0x7f0d, fn(
        job: usize, class: u32, buf: *mut u8, len: u32, ret: *mut u32
    );
    NtIsProcessInJob = 0x7f0e, fn(process: isize, job: usize);
    NtOpenJobObject = 0x7f64, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes
    );
    NtTerminateJobObject = 0x7f65, fn(job: usize, status: u32);
    // Keyed events (gala's numbers, unverified).
    NtCreateKeyedEvent = 0x7f0f, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes, flags: u32
    );
    NtOpenKeyedEvent = 0x7f10, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes
    );
    NtWaitForKeyedEvent = 0x7f11, fn(h: usize, key: usize, alertable: u8, timeout: *const i64);
    NtReleaseKeyedEvent = 0x7f12, fn(h: usize, key: usize, alertable: u8, timeout: *const i64);
    // Directory change notification (gala's number, unverified).
    NtNotifyChangeDirectoryFile = 0x7f13, fn(
        h: usize, event: usize, apc: usize, apc_context: usize, iosb: *mut [usize; 2],
        buffer: *mut u8, length: u32, filter: u32, tree: u8
    );
    // Scatter/gather file I/O (gala's numbers, unverified).
    NtReadFileScatter = 0x7f14, fn(
        h: usize, event: usize, apc: usize, apc_context: usize, iosb: *mut [usize; 2],
        segments: *const u64, length: u32, offset: *const i64, key: *const u32
    );
    NtWriteFileGather = 0x7f15, fn(
        h: usize, event: usize, apc: usize, apc_context: usize, iosb: *mut [usize; 2],
        segments: *const u64, length: u32, offset: *const i64, key: *const u32
    );
    // Tokens (gala's numbers, unverified; docs/SECURITY.md).
    NtOpenProcessToken = 0x7f16, fn(process: isize, access: u32, token: *mut usize);
    NtOpenProcessTokenEx = 0x7f17, fn(
        process: isize, access: u32, attributes: u32, token: *mut usize
    );
    NtOpenThreadToken = 0x7f18, fn(thread: isize, access: u32, as_self: u8, token: *mut usize);
    NtOpenThreadTokenEx = 0x7f19, fn(
        thread: isize, access: u32, as_self: u8, attributes: u32, token: *mut usize
    );
    NtQueryInformationToken = 0x7f1a, fn(
        token: usize, class: u32, buf: *mut u8, len: u32, ret: *mut u32
    );
    NtAdjustPrivilegesToken = 0x7f1b, fn(
        token: usize, disable_all: u8, new: *const u8, length: u32, previous: *mut u8,
        ret: *mut u32
    );
    NtDuplicateToken = 0x7f1c, fn(
        token: usize, access: u32, attributes: *const ObjectAttributes, effective_only: u8,
        kind: u32, new: *mut usize
    );
    NtFilterToken = 0x7f1d, fn(
        token: usize, flags: u32, disable: *const u8, delete: *const u8, restrict: *const u8,
        new: *mut usize
    );
    NtCreateLowBoxToken = 0x7f57, fn(
        new: *mut usize, token: usize, access: u32, attributes: *const ObjectAttributes,
        package: *const u8, capability_count: u32, capabilities: *const u8, handle_count: u32,
        handles: *const usize
    );
    NtPrivilegeCheck = 0x7f1e, fn(token: usize, set: *mut u8, result: *mut u8);
    NtImpersonateAnonymousToken = 0x7f66, fn(thread: usize);
    NtSignalAndWaitForSingleObject = 0x7f67, fn(
        signal: usize, wait: usize, alertable: u8, timeout: *const i64);
    NtAccessCheck = 0x7f59, fn(
        descriptor: *const u8, token: usize, access: u32, mapping: *const u32, set: *mut u8,
        length: *mut u32, granted: *mut u32, status: *mut u32
    );
    // Security descriptors (gala's numbers, unverified).
    NtQuerySecurityObject = 0x7f1f, fn(
        h: usize, info: u32, sd: *mut u8, length: u32, needed: *mut u32
    );
    NtSetSecurityObject = 0x7f20, fn(h: usize, info: u32, sd: *const u8);
    // gala's own: advapi32's private-object descriptors (see the kernel).
    GalaNewSecurityObject = 0x7f28, fn(
        parent: *const u8, creator: *const u8, container: u32, flags: u32, token: usize,
        mapping: *const u32, buffer: *mut u8, length: u32, needed: *mut u32
    );
    GalaSetSecurityObject = 0x7f29, fn(
        info: u32, modification: *const u8, object: *const u8, flags: u32, token: usize,
        mapping: *const u32, buffer: *mut u8, length: u32, needed: *mut u32
    );
    // gala's logon service (LogonUserW).
    GalaLogonUser = 0x7f21, fn(
        user: *const UnicodeString, domain: *const UnicodeString,
        password: *const UnicodeString, kind: u32, token: *mut usize
    );
    // gala's account lookups (LookupAccountName/Sid in LSA's role).
    GalaAccountNames = 0x7f2f, fn(which: u32, buffer: *mut u8, length: u32, needed: *mut u32);
    // gala's network logon (NTLMv2 checked, for secur32's NTLM server).
    GalaLogonNetwork = 0x7fb1, fn(
        user: *const UnicodeString, domain: *const UnicodeString, request: *const u8,
        length: u32, key: *mut u8, token: *mut usize
    );
    NtAllocateLocallyUniqueId = 0x7f22, fn(luid: *mut u64);
    NtSetInformationToken = 0x7f23, fn(token: usize, class: u32, info: *const u8, length: u32);
    NtUnmapViewOfSection = 0x2a, fn(process: isize, base: usize);
    NtMapViewOfSection = 0x28, fn(
        section: usize, process: isize, base: *mut usize, zero_bits: usize, commit: usize,
        offset: *mut u64, size: *mut usize, inherit: u32, kind: u32, protect: u32
    );
    NtOpenFile = 0x33, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes,
        iosb: *mut [usize; 2], share: u32, options: u32
    );
    NtCreateSection = 0x4a, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes, size: *const i64,
        protect: u32, attributes: u32, file: usize
    );
    NtOpenSection = 0x37, fn(handle: *mut usize, access: u32, attributes: *const ObjectAttributes);
    NtQuerySection = 0x51, fn(h: usize, class: u32, buf: *mut u8, len: usize, ret: *mut usize);
    NtProtectVirtualMemory = 0x50, fn(
        process: isize, base: *mut usize, size: *mut usize, protect: u32, old: *mut u32
    );
    // gala's number, unverified.
    NtFlushInstructionCache = 0x7f2e, fn(process: isize, base: usize, size: usize);
    // Mutants and semaphores. 0x0a and 0x20 are long-stable on x64; the
    // others vary by build: gala's choices (kernel/src/nt/syscalls.rs).
    NtReleaseSemaphore = 0x0a, fn(h: usize, count: i32, previous: *mut i32);
    NtReleaseMutant = 0x20, fn(h: usize, previous: *mut i32);
    NtCreateMutant = 0xc3, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes, owner: u8
    );
    NtCreateSemaphore = 0xcf, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes, initial: i32,
        maximum: i32
    );
    NtOpenMutant = 0x12c, fn(handle: *mut usize, access: u32, attributes: *const ObjectAttributes);
    NtOpenSemaphore = 0x12f, fn(handle: *mut usize, access: u32, attributes: *const ObjectAttributes);
    NtQueryMutant = 0x146, fn(h: usize, class: u32, buf: *mut u8, len: u32, ret: *mut u32);
    NtQuerySemaphore = 0x15a, fn(h: usize, class: u32, buf: *mut u8, len: u32, ret: *mut u32);
    // Symbolic links and directory queries (gala's numbers, unverified).
    NtCreateSymbolicLinkObject = 0xd1, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes,
        target: *const UnicodeString
    );
    NtOpenSymbolicLinkObject = 0x137, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes
    );
    NtQuerySymbolicLinkObject = 0x16a, fn(h: usize, target: *mut UnicodeString, returned: *mut u32);
    // I/O completion ports: 0x09 is long-stable on x64; the others are
    // gala's numbers (unverified).
    NtRemoveIoCompletion = 0x09, fn(
        h: usize, key: *mut usize, apc_context: *mut usize, iosb: *mut [usize; 2],
        timeout: *const i64
    );
    NtCreateIoCompletion = 0xc9, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes, count: u32
    );
    NtSetIoCompletion = 0x1b0, fn(
        h: usize, key: usize, apc_context: usize, status: u32, information: usize
    );
    NtQueryIoCompletion = 0x14f, fn(h: usize, class: u32, buf: *mut u8, len: u32, ret: *mut u32);
    // Thread suspension and register state (gala's numbers, unverified).
    NtGetContextThread = 0xf2, fn(h: usize, context: *mut u8);
    NtSetContextThread = 0x18d, fn(h: usize, context: *const u8);
    NtSuspendThread = 0x1bc, fn(h: usize, previous: *mut u32);
    // Processors (gala's number, unverified).
    NtGetCurrentProcessorNumber = 0xf8, fn();
    // For gala's kernel32 (long-stable x64 numbers).
    NtWaitForSingleObject = 0x04, fn(h: usize, alertable: u8, timeout: *const i64);
    NtWriteFile = 0x08, fn(
        h: usize, event: usize, apc: usize, apc_context: usize, iosb: *mut [usize; 2],
        buffer: *const u8, length: u32, offset: *const i64, key: *const u32
    );
    NtSetEvent = 0x0e, fn(h: usize, previous: *mut i32);
    NtAllocateVirtualMemory = 0x18, fn(
        process: isize, base: *mut usize, zero_bits: usize, size: *mut usize, kind: u32,
        protect: u32
    );
    NtFreeVirtualMemory = 0x1e, fn(process: isize, base: *mut usize, size: *mut usize, kind: u32);
    NtReadVirtualMemory = 0x3f, fn(process: isize, base: usize, buffer: *mut u8, size: usize, done: *mut usize);
    NtWriteVirtualMemory = 0x3a, fn(process: isize, base: usize, buffer: *const u8, size: usize, done: *mut usize);
    NtSetInformationThread = 0x0d, fn(h: usize, class: u32, buf: *const u8, len: u32);
    NtLockFile = 0x123, fn(
        h: usize, event: usize, apc: usize, apc_context: usize, iosb: *mut [usize; 2],
        offset: *const i64, length: *const i64, key: u32, fail_immediately: u8, exclusive: u8
    );
    NtUnlockFile = 0x1c5, fn(h: usize, iosb: *mut [usize; 2], offset: *const i64, length: *const i64, key: u32);
    NtOpenProcess = 0x26, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes, client_id: *const [usize; 2]
    );
    NtQueryPerformanceCounter = 0x31, fn(counter: *mut i64, frequency: *mut i64);
    NtDelayExecution = 0x34, fn(alertable: u8, interval: *const i64);
    NtOpenEvent = 0x40, fn(handle: *mut usize, access: u32, attributes: *const ObjectAttributes);
    NtQueryEvent = 0x56, fn(h: usize, class: u32, buf: *mut u8, len: u32, ret: *mut u32);
    NtOpenDirectoryObject = 0x58, fn(handle: *mut usize, access: u32, attributes: *const ObjectAttributes);
    // gala's own services: the desktop's windows (nt::desktop).
    GalaWindowCreate = 0x7f30, fn(x: i32, y: i32, w: u32, h: u32, title: *const u16, len: usize, id: *mut u32, style: u32);
    GalaWindowShow = 0x7f31, fn(id: u32, show: u8);
    GalaWindowPresent = 0x7f32, fn(id: u32, x: i32, y: i32, w: u32, h: u32, pixels: *const u32, stride: usize);
    GalaWindowDestroy = 0x7f33, fn(id: u32);
    GalaWindowListen = 0x7f34, fn(event: *mut core::ffi::c_void);
    GalaWindowInput = 0x7f35, fn(records: *mut u8, max: u32, count: *mut u32);
    GalaScreenInfo = 0x7f36, fn(info: *mut [i32; 8]);
    GalaWindowPlace = 0x7f37, fn(id: u32, x: i32, y: i32, w: u32, h: u32);
    GalaWindowSetTitle = 0x7f38, fn(id: u32, title: *const u16, len: usize);
    GalaWindowCapture = 0x7f39, fn(id: u32);
    GalaConsoleHost = 0x7f3a, fn(id: u32, event: *mut core::ffi::c_void);
    GalaConsoleRead = 0x7f3b, fn(id: u32, buf: *mut u8, len: u32, count: *mut u32);
    GalaConsoleInput = 0x7f3c, fn(id: u32, records: *const u8, count: u32);
    GalaConsoleInputEvents = 0x7f3d, fn(records: *mut u8, max: u32, count: *mut u32, flags: u32);
    GalaWindowSetIcon = 0x7f3e, fn(id: u32, pixels: *const u32, size: usize);
    GalaConsoleMode = 0x7f3f, fn(mode: u32, set: u32);
    // HTTP carried by the host (nt::hosthttp): the browser's fetch.
    GalaHttpOpen = 0x7f60, fn(
        handle: *mut usize, origin: *const u8, origin_len: u32, message: *const u8,
        message_len: u32, timeout_ms: u32
    );
    GalaHttpRead = 0x7f61, fn(h: usize, buf: *mut u8, len: u32, count: *mut u32, timeout_ms: u32);
    GalaConsoleCtrl = 0x7f40, fn(seen: *mut u32);
    GalaConsoleCreate = 0x7f80, fn(flags: u32, size: u32, info: *mut [u32; 2]);
    GalaConsoleSize = 0x7f81, fn(id: u32, size: *mut u32, set: u32);
    GalaConsoleClose = 0x7f82, fn(id: u32);
    GalaConsoleTrace = 0x7f83, fn(id: u32, direction: u32, bytes: *const u8, len: usize);
    // Moving a process between consoles (nt::conattach): FreeConsole,
    // AllocConsole, AttachConsole, `gala console attach` and `detach`.
    GalaConsoleAttach = 0x7f84, fn(op: u32, pid: u32, flags: u32, out: *mut [u32; 2]);
    // Object identity (gala's number, unverified): CompareObjectHandles.
    NtCompareObjects = 0x7f90, fn(first: usize, second: usize);
    // Process suspension (gala's numbers, unverified).
    NtSuspendProcess = 0x7f91, fn(process: usize);
    NtOpenThread = 0x7f93, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes, client_id: *const [usize; 2]
    );
    NtResumeProcess = 0x7f92, fn(process: usize);
    // Window stations and desktops (gala's own; nt::winsta), for user32.
    GalaUserObjectOpen = 0x7fa0, fn(
        kind: u32, name: *const u16, length: u32, access: u32, inherit: u32, handle: *mut usize
    );
    GalaUserObjectConnection = 0x7fa1, fn(what: u32, tid: u32, handle: *mut usize);
    GalaUserObjectSet = 0x7fa2, fn(what: u32, handle: usize);
    GalaUserObjectClose = 0x7fa3, fn(kind: u32, handle: usize);
    GalaUserObjectInformation = 0x7fa4, fn(
        handle: usize, index: u32, buffer: *mut u8, length: u32, needed: *mut u32
    );
    GalaUserObjectEnum = 0x7fa5, fn(handle: usize, buffer: *mut u8, length: u32, needed: *mut u32);
    GalaUserObjectCreate = 0x7fa6, fn(
        kind: u32, attributes: *const ObjectAttributes, access: u32, flags: u32, heap: u32,
        handle: *mut usize
    );
    // Sessions' presenters (gala's own; nt::session_calls), for `gala attach`.
    GalaSession = 0x7fb0, fn(op: u64, session: u32, arg: u64, buffer: u64, length: u64);
    // The sound service (gala's own; nt::sound_calls), for mmdevapi and
    // audioses: the endpoints, the shared mode's client streams.
    GalaSound = 0x7fb8, fn(op: u64, handle: u64, arg: u64, buffer: u64, length: u64);
    // The window station's clipboard (gala's own; nt::clipboard_calls), for user32.
    GalaClipboardOpen = 0x7fc0, fn(hwnd: u64);
    GalaClipboardClose = 0x7fc1, fn(locale: u32);
    GalaClipboardEmpty = 0x7fc2, fn();
    GalaClipboardSet = 0x7fc3, fn(format: u32, kind: u32, data: *const u8, length: u32, serial: *mut u32);
    GalaClipboardGet = 0x7fc4, fn(format: u32, buffer: *mut u8, length: u32, info: *mut u8);
    GalaClipboardInfo = 0x7fc5, fn(record: *mut u8);
    GalaClipboardFormats = 0x7fc6, fn(formats: *mut u32, max: u32, count: *mut u32);
    GalaClipboardListener = 0x7fc7, fn(hwnd: u64, add: u32);
    // The service control manager (gala's own; nt::scm_calls), for advapi32.
    GalaScmOpen = 0x7fd0, fn(access: u32, handle: *mut usize);
    GalaServiceOpen = 0x7fd1, fn(scm: usize, name: *const u16, length: u32, access: u32, handle: *mut usize);
    GalaServiceCreate = 0x7fd2, fn(scm: usize, record: *const u8, length: u32, access: u32, handle: *mut usize);
    GalaServiceQuery = 0x7fd3, fn(service: usize, class: u32, buffer: *mut u8, length: u32, needed: *mut u32);
    GalaServiceEnum = 0x7fd4, fn(
        scm: usize, kinds: u32, states: u32, buffer: *mut u8, length: u32, needed: *mut u32
    );
    GalaServiceControl = 0x7fd5, fn(handle: usize, op: u32, code: u32, status: *mut u32);
    GalaServiceConfigure = 0x7fd7, fn(service: usize, level: u32, record: *const u8, length: u32);
    GalaServiceDispatch = 0x7fd8, fn(op: u32, value: u32, buffer: *mut u8, length: u32, needed: *mut u32);
    // The WSL facade (gala's own; nt::wsl_calls), for wsl.exe.
    GalaLxNode = 0x7fe0, fn(root: usize, record: *const u8, length: usize);
    GalaLxSpawn = 0x7fe1, fn(record: *const u8, length: usize, process: *mut usize);
    GalaLxDistro = 0x7fe2, fn(op: u32, root: usize, name: *const u8, length: usize, count: *mut u64);
    // The task manager's data (nt::tasks): every process of both
    // personalities, the machine's load, End task for Linux processes.
    GalaTasks = 0x7fe8, fn(op: u32, arg: usize, buffer: *mut u8, length: u32, returned: *mut u32);
    GalaWindowRegister = 0x7f41, fn(info: *const u8, hwnd: *mut u64);
    GalaWindowUpdate = 0x7f42, fn(info: *const u8);
    GalaWindowUnregister = 0x7f43, fn(hwnd: u64);
    GalaWindowQuery = 0x7f44, fn(hwnd: u64, info: *mut u8);
    GalaWindowChildren = 0x7f45, fn(parent: u64, hwnds: *mut u64, max: u32, count: *mut u32);
    GalaWindowPost = 0x7f46, fn(hwnd: u64, message: u32, wparam: u64, lparam: u64);
    GalaWindowPosted = 0x7f47, fn(records: *mut u8, max: u32, count: *mut u32);
    GalaWindowSend = 0x7f48, fn(request: *const u8, id: *mut u64);
    GalaWindowSendWait = 0x7f49, fn(id: u64, ms: u32, result: *mut i64, out: *mut u8, out_len: *mut u32);
    GalaWindowReceive = 0x7f4a, fn(tid: u32, head: *mut u8, input: *mut u8, max: u32);
    GalaWindowReply = 0x7f4b, fn(id: u64, result: i64, out: *const u8, len: u32);
    GalaWindowPostThread = 0x7f50, fn(tid: u32, message: u32, wparam: u64, lparam: u64);
    GalaWindowSendAbandon = 0x7f51, fn(id: u64);
    GalaWindowCompose = 0x7f68, fn(hwnd: u64, request: *const u32, pixels: *const u32, stride: usize);
    GalaWindowSurface = 0x7f52, fn(hwnd: u64, section: usize, offset: u64, width: u32, height: u32);
    GalaWindowSurfaceOpen = 0x7f53, fn(hwnd: u64, section: *mut usize, info: *mut u8);
    GalaWindowDrag = 0x7f54, fn(id: u32);
    GalaWindowBlend = 0x7f6f, fn(id: u32, flags: u32, opacity: u32, key: u32);
    GalaWindowResize = 0x7f55, fn(id: u32, edges: u32);
    GalaWindowFind = 0x7f56, fn(
        parent: u64, after: u64, class: *const UnicodeString, title: *const UnicodeString, hwnd: *mut u64
    );
    // UIPI's message filters (ChangeWindowMessageFilter(Ex)).
    GalaWindowFilter = 0x7f6a, fn(hwnd: u64, message: u32, action: u32, ext_status: *mut u32);
    // Input idleness (WaitForInputIdle): reported by a message wait,
    // waited for through a process handle.
    GalaWindowIdle = 0x7f6b, fn();
    GalaWindowWaitIdle = 0x7f6c, fn(process: usize, ms: u32);
    // UAC's elevation: the consent prompt, then the program with the
    // caller's full token (shell32's "runas"; kernel nt::elevate).
    GalaElevate = 0x7f6d,
        fn(program: *const u16, program_len: u32, params: *const u16, params_len: u32, process: *mut usize);
    // The screen's DPI and the user's change of it (nt::desktop::dpi).
    GalaDisplayDpi = 0x7f6e, fn(info: *mut [u32; 8], set: u32);
    // WinEvents across processes (SetWinEventHook, NotifyWinEvent).
    GalaWinEventHook = 0x7f70, fn(min: u32, max: u32, pid: u32, tid: u32, flags: u32, id: *mut u32);
    GalaWinEventUnhook = 0x7f71, fn(id: u32);
    GalaWinEventNotify = 0x7f72, fn(event: u32, hwnd: u64, object: i32, child: i32);
    GalaWinEventTake = 0x7f73, fn(records: *mut u8, max: u32, count: *mut u32);
    // The notification area (Shell_NotifyIcon, Shell_NotifyIconGetRect).
    GalaTrayIcon = 0x7f74, fn(op: u32, request: *const u8, length: usize, rect: *mut i32);
    GalaPointerDevices = 0x7f75, fn(info: *mut [u32; 4]);
    // The keyed mutex a Direct3D runtime hands a shared surface over
    // with (gdi32's nine D3DKMT calls; nt::keyed_mutex). One service
    // for all of them: the op is its first argument.
    GalaKeyedMutex = 0x7f78,
        fn(op: usize, args: *mut u8, timeout: *const i64, private: *mut u8);
    // gala's test-only clock control and its mocked random source (R7).
    GalaClockControl = 0x7f4c, fn(operation: u32, a: i64, b: i64, state: *mut u8);
    GalaRandom = 0x7f4d, fn(buffer: *mut u8, length: usize);
    // The shell's named actions (nt::action; 0x7f4c-0x7f56 are taken).
    GalaDesktopAction = 0x7f58, fn(request: *const u8, len: u32, out: *mut u8, out_len: u32, returned: *mut u32);
    // gala's updater (kernel nt::update_calls; `gala update`).
    GalaUpdate = 0x7f5e, fn(op: u64, a: u64, b: u64, c: u64, d: u64);
    // gala's number, UNVERIFIED.
    NtCreateDirectoryObject = 0x7f24, fn(handle: *mut usize, access: u32, attributes: *const ObjectAttributes);
    NtClearEvent = 0x3e, fn(h: usize);
    // NtPulseEvent: gala's number, UNVERIFIED.
    NtPulseEvent = 0x7f2a, fn(h: usize, previous: *mut i32);
    NtQuerySystemTime = 0x5a, fn(time: *mut i64);
    NtCreateEvent = 0x48, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes, kind: u32,
        initial: u8
    );
    // More for gala's kernel32 (long-stable x64 numbers).
    NtQueryInformationProcess = 0x19, fn(
        process: isize, class: u32, buf: *mut u8, len: u32, ret: *mut u32
    );
    NtSetInformationProcess = 0x1c, fn(process: isize, class: u32, buf: *const u8, len: u32);
    NtQueryVirtualMemory = 0x23, fn(
        process: isize, address: usize, class: u32, buf: *mut u8, len: usize, ret: *mut usize
    );
    NtQuerySystemInformation = 0x36, fn(class: u32, buf: *mut u8, len: u32, ret: *mut u32);
    NtSetSystemInformation = 0x1c6, fn(class: u32, buf: *mut u8, len: u32);
    // The firmware's variables: gala's numbers, UNVERIFIED.
    NtQuerySystemEnvironmentValueEx = 0x7f62, fn(
        name: *const u8, guid: *const u8, value: *mut u8, length: *mut u32, attributes: *mut u32
    );
    NtSetSystemEnvironmentValueEx = 0x7f63, fn(
        name: *const u8, guid: *const u8, value: *const u8, length: u32, attributes: u32
    );
    // Power: gala's number, UNVERIFIED (ExitWindowsEx's).
    NtShutdownSystem = 0x7f79, fn(action: u32);
    // Power: gala's number, UNVERIFIED (GetSystemPowerStatus's and
    // CallNtPowerInformation's).
    NtPowerInformation = 0x7f7a, fn(
        level: u32, input: *const u8, input_length: u32, output: *mut u8, output_length: u32
    );
    // Power: gala's number, UNVERIFIED (SetSuspendState's).
    NtInitiatePowerAction = 0x7f7b, fn(action: u32, lightest: u32, flags: u32, asynchronous: u32);
    NtDuplicateObject = 0x3c, fn(
        source_process: isize, source: usize, target_process: isize, target: *mut usize,
        access: u32, attributes: u32, options: u32
    );
    NtYieldExecution = 0x46, fn();
    NtQueryInformationThread = 0x25, fn(
        h: usize, class: u32, buf: *mut u8, len: u32, ret: *mut u32
    );
    NtCreateThread = 0x4e, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes, process: isize,
        client_id: *mut [usize; 2], context: *const u8, initial_teb: *const [usize; 5],
        suspended: u8
    );
    NtResumeThread = 0x52, fn(h: usize, previous: *mut u32);
    NtQueueApcThread = 0x45, fn(h: usize, routine: usize, a1: usize, a2: usize, a3: usize);
    NtQueueApcThreadEx2 = 0x7f4e, fn(
        h: usize, reserve: usize, flags: usize, routine: usize, a1: usize, a2: usize,
        a3: usize
    );
    // Files (long-stable x64 numbers).
    NtReadFile = 0x06, fn(
        h: usize, event: usize, apc: usize, apc_context: usize, iosb: *mut [usize; 2],
        buffer: *mut u8, length: u32, offset: *const i64, key: *const u32
    );
    // Device controls (AFD sockets; long-stable x64 number).
    NtDeviceIoControlFile = 0x07, fn(
        h: usize, event: usize, apc: usize, apc_context: usize, iosb: *mut [usize; 2],
        code: u32, input: *const u8, input_length: u32, output: *mut u8, output_length: u32
    );
    NtQueryInformationFile = 0x11, fn(
        h: usize, iosb: *mut [usize; 2], buf: *mut u8, len: u32, class: u32
    );
    NtQueryDirectoryFile = 0x35, fn(
        h: usize, event: usize, apc: usize, apc_context: usize, iosb: *mut [usize; 2],
        buf: *mut u8, len: u32, class: u32, single: u8, mask: *const UnicodeString,
        restart: u8
    );
    NtQueryAttributesFile = 0x3d, fn(attributes: *const ObjectAttributes, info: *mut u8);
    NtQueryFullAttributesFile = 0x7f5f, fn(attributes: *const ObjectAttributes, info: *mut u8);
    NtFlushBuffersFile = 0x4b, fn(h: usize, iosb: *mut [usize; 2]);
    NtCreateFile = 0x55, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes,
        iosb: *mut [usize; 2], allocation: *const i64, file_attributes: u32, share: u32,
        disposition: u32, options: u32, ea: *const u8, ea_length: u32
    );
    NtQueryObject = 0x10, fn(h: usize, class: u32, buf: *mut u8, len: u32, ret: *mut u32);
    NtQueryVolumeInformationFile = 0x49, fn(
        h: usize, iosb: *mut [usize; 2], buf: *mut u8, len: u32, class: u32
    );
    NtSetInformationFile = 0x27, fn(
        h: usize, iosb: *mut [usize; 2], buf: *const u8, len: u32, class: u32
    );
    NtTerminateThread = 0x53, fn(h: isize, status: u32);
    NtWaitForMultipleObjects = 0x5b, fn(
        count: u32, handles: *const usize, wait_type: u32, alertable: u8, timeout: *const i64
    );
    // gala's own service: report a gap to the kernel's missing-features
    // ledger (not part of Windows; gala's DLLs only).
    GalaRecordMissing = 0x7f00, fn(name: *const u8, length: usize, what: u32, detail: u64);
    // gala's own: call tracing (`trace_from=`, nt::tracecall). Op 0
    // asks for the value the run was given, op 1 records a call.
    // 64-bit only: no DLL whose slots are traced is built for WOW64.
    GalaTrace = 0x7f2b, fn(op: u64, a: u64, b: u64, c: u64);
    // gala's own: import tracing (`imports=`, nt::traceimports). Op 0
    // asks whether this process's import slots are armed and for the DLL
    // they must come from, op 1 reports imports just bound so that the
    // kernel can arm them, op 2 says that a walk of this thread's frames
    // is about to begin and asks for the return address of the call it
    // begins in (`walking`).
    GalaImports = 0x7f2c, fn(op: u64, a: u64, b: u64, c: u64);
    // gala's own: the trace session gala starts on a program's behalf
    // (`etw=`, nt::etw). Op 0 asks what the run wants of a session (a
    // provider id, a level and a keyword, or nothing at all), op 1 hands
    // over one event the session kept.
    GalaEtw = 0x7f2d, fn(op: usize, a: usize, b: usize, c: usize);
    // gala's own: the exception no handler took, before the top-level
    // filter runs (null: the filter continued); the kernel's crash report
    // describes it whatever status the process then ends with.
    GalaUnhandledException = 0x7f5c, fn(
        record: *const u8,
        context: *const u8,
        walk: *const crate::Walk
    );
    // gala's own: an exception the program's own handlers took, which
    // the dispatcher is about to resume the thread past -- reported for
    // the first of a (code, place) pair and then at each tenfold of its
    // count (`handled`). Scalars, not a u64 count: a 32-bit stub would
    // pass a u64 as two stack slots.
    GalaHandledException = 0x7f5d, fn(
        record: *const u8,
        resume: usize,
        count: usize,
        ptr32: usize
    );
    // gala's own: a DLL the startup loads for the process whatever the
    // executable imports (kernel32), reported when no import of the
    // executable names it or when it did not load (`load_kernel32`).
    // Scalars, as above.
    GalaStartupModule = 0x7f76, fn(name: *const u8, length: usize, status: u32, imported: u32);
    // Waitable timers (gala's numbers, unverified).
    NtCreateTimer = 0xd9, fn(
        handle: *mut usize, access: u32, attributes: *const ObjectAttributes, kind: u32
    );
    NtOpenTimer = 0x13d, fn(handle: *mut usize, access: u32, attributes: *const ObjectAttributes);
    NtQueryTimer = 0x15f, fn(h: usize, class: u32, buf: *mut u8, len: u32, ret: *mut u32);
    NtSetTimer = 0x19e, fn(
        h: usize, due: *const i64, routine: usize, context: usize, resume: u8, period: i32,
        previous: *mut u8
    );
    NtCancelTimer = 0xbd, fn(h: usize, current: *mut u8);
    NtQueryDirectoryObject = 0x14a, fn(
        h: usize, buf: *mut u8, len: u32, single: u8, restart: u8, context: *mut u32,
        returned: *mut u32
    );
}

#[repr(C)]
pub struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
pub struct ObjectAttributes {
    length: u32,
    root_directory: usize,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: usize,
    security_quality_of_service: usize,
}

const STATUS_SUCCESS: u32 = 0;
const STATUS_IMAGE_NOT_AT_BASE: u32 = 0x4000_0003;
/// A view of an image for another machine (informational: mapped).
const STATUS_IMAGE_MACHINE_TYPE_MISMATCH: u32 = 0x4000_000e;
const STATUS_DLL_NOT_FOUND: u32 = 0xc000_0135;
const STATUS_ENTRYPOINT_NOT_FOUND: u32 = 0xc000_0139;
const STATUS_INVALID_IMAGE_FORMAT: u32 = 0xc000_007b;

fn rd32(addr: usize) -> u32 {
    // SAFETY: callers read inside mapped images and system structures.
    unsafe { (addr as *const u32).read_unaligned() }
}

fn rd64(addr: usize) -> u64 {
    // SAFETY: as above.
    unsafe { (addr as *const u64).read_unaligned() }
}

/// The size of a pointer (and of an IAT slot, a TLS array slot).
const PTR: usize = core::mem::size_of::<usize>();

/// A pointer-sized value (an address in this build's images and system
/// structures).
fn rdp(addr: usize) -> usize {
    // SAFETY: as above.
    unsafe { (addr as *const usize).read_unaligned() }
}

/// The UNICODE_STRING at `addr` (Length, then the buffer a pointer
/// further).
fn unicode_at(addr: usize) -> &'static [u16] {
    let len = usize::from(rd32(addr) as u16) / 2;
    // SAFETY: a UNICODE_STRING the kernel or the loader filled in.
    unsafe { core::slice::from_raw_parts(rdp(addr + PTR) as *const u16, len) }
}

/// ProcessParameters->ImagePathName.
fn image_path() -> &'static [u16] {
    unicode_at(rdp(peb() + PEB_PROCESS_PARAMETERS) + PARAMS_IMAGE_PATH)
}

/// PEB.ImageBaseAddress: the executable.
fn image_base() -> usize {
    rdp(peb() + PEB_IMAGE_BASE)
}

/// A NUL-terminated string inside a mapped image.
fn c_str(addr: usize) -> &'static [u8] {
    let mut n = 0;
    // SAFETY: names in import/export tables are NUL-terminated.
    unsafe {
        while *((addr + n) as *const u8) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(addr as *const u8, n)
    }
}

/// The IMAGE_DATA_DIRECTORY `index` of the image at `base`: (rva, size).
fn directory(base: usize, index: usize) -> (usize, usize) {
    let opt = base + rd32(base + 0x3c) as usize + 24 + DATA_DIRECTORIES;
    (rd32(opt + 8 * index) as usize, rd32(opt + 4 + 8 * index) as usize)
}

/// The section headers of the image at `base`: for each, its address
/// (the name is the first 8 bytes, Characteristics 36 in) and the
/// addresses the section covers.
fn sections(base: usize) -> impl Iterator<Item = (usize, core::ops::Range<usize>)> {
    let nt = base + rd32(base + 0x3c) as usize;
    let count = (rd32(nt + 4) >> 16) as usize; // NumberOfSections
    let table = nt + 24 + (rd32(nt + 20) & 0xffff) as usize; // past the optional header
    (0..count).map(move |i| {
        let s = table + 40 * i;
        let start = base + rd32(s + 12) as usize; // VirtualAddress
        (s, start..start + rd32(s + 8) as usize) // VirtualSize
    })
}

/// Whether `address` is code in a loaded DLL's `.gstub` section: the
/// exports gala's DLLs define for functions not implemented yet
/// (`gala_stubs`). Imports bind to them so that programs load, but a
/// program probing with GetProcAddress gets "not found", as it did before
/// the stub existed, and takes its fallback.
fn is_unimplemented_stub(address: usize) -> bool {
    let Some(base) = image_of(address) else { return false };
    sections(base).any(|(s, covers)| {
        rd64(s) == u64::from_le_bytes(*b".gstub\0\0") && covers.contains(&address)
    })
}

/// Whether `address` is in an executable section of the image at `base`.
/// What tells an import of a function from an import of a variable: see
/// `arm_imports`.
fn in_code(base: usize, address: usize) -> bool {
    // IMAGE_SCN_MEM_EXECUTE.
    sections(base).any(|(s, covers)| rd32(s + 36) & 0x2000_0000 != 0 && covers.contains(&address))
}

/// Export `name` (or `ordinal` if `name` is empty) of the image at `base`.
fn export(base: usize, name: &[u8], ordinal: u32) -> Option<usize> {
    export_at_depth(base, name, ordinal, 0)
}

/// `export`, following forwarders (`DLL.Function` or `DLL.#ordinal`
/// strings in place of an address) at most a few levels deep. A forwarder
/// loads its target DLL (a reference that stays, as on Windows).
fn export_at_depth(base: usize, name: &[u8], ordinal: u32, depth: u32) -> Option<usize> {
    let (rva, size) = directory(base, 0);
    if rva == 0 {
        return None;
    }
    let dir = base + rva;
    let functions = base + rd32(dir + 28) as usize;
    let index = if name.is_empty() {
        ordinal.checked_sub(rd32(dir + 16))? as usize // minus Base
    } else {
        let names = base + rd32(dir + 32) as usize;
        let ordinals = base + rd32(dir + 36) as usize;
        // The name pointer table is in lexical order, "to allow binary
        // searches" (the PE format's documentation; Wine's loader searches
        // it so too): a walk of every name was most of the time of
        // binding a large DLL's imports (kernel32's 870 names per
        // imported function), and of an x64 process's start on ARM64.
        let mut lo = 0;
        let mut hi = rd32(dir + 24) as usize;
        let i = loop {
            if lo >= hi {
                return None;
            }
            let mid = lo + (hi - lo) / 2;
            match c_str(base + rd32(names + 4 * mid) as usize).cmp(name) {
                core::cmp::Ordering::Equal => break mid,
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
            }
        };
        // SAFETY: inside the export directory.
        usize::from(unsafe { ((ordinals + 2 * i) as *const u16).read_unaligned() })
    };
    if index >= rd32(dir + 20) as usize {
        return None;
    }
    let target = rd32(functions + 4 * index) as usize;
    // RVA 0: an ordinal the linker left without an export (a gap in a
    // DLL's numbering), not an export at the image's base.
    if target == 0 {
        return None;
    }
    if !(rva..rva + size).contains(&target) {
        return Some(base + target);
    }
    // A forwarder string.
    if depth == 4 {
        return None;
    }
    let forward = c_str(base + target);
    let dot = forward.iter().rposition(|&b| b == b'.')?;
    let (dll, function) = (&forward[..dot], &forward[dot + 1..]);
    let mut module = [0u8; MAX_NAME];
    let len = normalize(dll.iter().map(|&b| u16::from(b)), &mut module).ok()?;
    let slot = load_module(&module[..len], Search::Default).ok()?;
    let target_base = with_modules(|m| m[slot].base);
    match function.strip_prefix(b"#") {
        Some(digits) => {
            let ordinal = digits
                .iter()
                .try_fold(0u32, |n, &d| d.is_ascii_digit().then(|| n * 10 + u32::from(d - b'0')))?;
            export_at_depth(target_base, &[], ordinal, depth + 1)
        }
        None => export_at_depth(target_base, function, 0, depth + 1),
    }
}

/// Where a DLL is looked for.
#[derive(Clone, Copy)]
enum Search<'a> {
    /// In the directories the load's flags say (`search_directories`).
    Default,
    /// This directory only (a path with a directory was given; ends with
    /// a backslash).
    Dir(&'a [u16]),
    /// As `Default`, with this relative directory (ending with a
    /// backslash) after each directory searched: LoadLibrary's
    /// `plugins\x.dll`, whose "entire relative path is appended to every
    /// token in the DLL search path" (LoadLibraryEx's documentation).
    Under(&'a [u16]),
}

/// Room for a directory's path.
const MAX_DIRECTORY: usize = 280;

/// `<NtSystemRoot>` + `under` in `out`: its length.
fn windows_directory(out: &mut [u16; MAX_DIRECTORY], under: &[u8]) -> usize {
    let mut n = 0;
    // SAFETY: KUSER_SHARED_DATA is mapped read-only at 0x7ffe0000 in every
    // process; NtSystemRoot (at +0x30) is a NUL-terminated WCHAR[260].
    unsafe {
        while n < 260 && *((0x7ffe_0030 + 2 * n) as *const u16) != 0 {
            out[n] = *((0x7ffe_0030 + 2 * n) as *const u16);
            n += 1;
        }
    }
    for &b in under {
        out[n] = u16::from(b);
        n += 1;
    }
    n
}

/// The current directory (with its last backslash).
fn current_directory() -> &'static [u16] {
    unicode_at(rdp(peb() + PEB_PROCESS_PARAMETERS) + PARAMS_CURRENT_DIRECTORY)
}

/// PATH's entry at `at` (a place in its value), which moves on behind it,
/// as a directory in `out`, ending with a backslash: its length (0: an
/// entry that is empty or names no directory). None: there is no more. The
/// environment is only read here, a copy at a time: files are opened
/// without its lock.
fn path_entry(at: &mut usize, out: &mut [u16; MAX_DIRECTORY]) -> Option<usize> {
    rtl::RtlAcquirePebLock();
    let entry = path_variable().and_then(|path| {
        let rest = path.get(*at..)?;
        let entry = rest.split(|&c| c == u16::from(b';')).next().unwrap_or(rest);
        *at += entry.len() + 1;
        Some(absolute_directory(entry, out))
    });
    rtl::RtlReleasePebLock();
    entry
}

/// The environment's PATH (with the PEB lock held).
fn path_variable() -> Option<&'static [u16]> {
    let mut at = rdp(rdp(peb() + PEB_PROCESS_PARAMETERS) + PARAMS_ENVIRONMENT);
    let name = b"PATH=";
    loop {
        // SAFETY: the block is NUL-terminated strings, the last one empty,
        // and stays while the lock is held.
        let entry = unsafe {
            let mut n = 0;
            while *(at as *const u16).add(n) != 0 {
                n += 1;
            }
            core::slice::from_raw_parts(at as *const u16, n)
        };
        if entry.is_empty() {
            return None;
        }
        let upper = |&c: &u16| u8::try_from(c).unwrap_or(0).to_ascii_uppercase();
        if entry.len() >= name.len() && entry.iter().zip(name).all(|(c, &b)| upper(c) == b) {
            return Some(&entry[name.len()..]);
        }
        at += 2 * (entry.len() + 1);
    }
}

/// The directory `text` of PATH in `out`, with a backslash at its end: a
/// relative one is below the current directory, one without a drive on its
/// drive. Its length (0: it is empty, or relative to another drive).
fn absolute_directory(text: &[u16], out: &mut [u16; MAX_DIRECTORY]) -> usize {
    let slash = |c: u16| c == u16::from(b'\\') || c == u16::from(b'/');
    let current = current_directory();
    let before: &[u16] = match text {
        [] => return 0,
        [a, b, ..] if slash(*a) && slash(*b) => &[],
        [_, colon, c, ..] if *colon == u16::from(b':') && slash(*c) => &[],
        [_, colon, ..] if *colon == u16::from(b':') => return 0,
        [a, ..] if slash(*a) => &current[..2.min(current.len())],
        _ => current,
    };
    let len = before.len() + text.len();
    if len >= out.len() {
        refuse(b"ntdll.dll!LdrLoadDll(PATH names a directory too long)", text.len());
        return 0;
    }
    out[..before.len()].copy_from_slice(before);
    out[before.len()..len].copy_from_slice(text);
    if slash(out[len - 1]) {
        return len;
    }
    out[len] = u16::from(b'\\');
    len + 1
}

/// Calls `f` with each directory (ending with a backslash) a DLL is
/// searched in, in order, until it has an answer. `flags` are the load's
/// LOAD_LIBRARY_SEARCH_*; without any it is Windows' standard order
/// (`dllpath_test`): the program's directory; SetDllDirectory's; the system
/// directory, the 16-bit one, the Windows directory; the current directory,
/// unless SetDllDirectory was called; PATH's. A program started with
/// `SYSTEM_FIRST` has the system directory before all of them.
fn search_directories<R>(flags: usize, mut f: impl FnMut(&[u16]) -> Option<R>) -> Option<R> {
    let mut dir = [0u16; MAX_DIRECTORY];
    let image_path = image_path();
    let program = image_path.iter().rposition(|&c| c == u16::from(b'\\')).map_or(0, |i| i + 1);
    let program = &image_path[..program];
    let where_flags =
        SEARCH_APPLICATION_DIR | SEARCH_USER_DIRS | SEARCH_SYSTEM32 | SEARCH_DEFAULT_DIRS;
    let system = flags & where_flags == 0 || flags & (SEARCH_SYSTEM32 | SEARCH_DEFAULT_DIRS) != 0;
    if system && SYSTEM_FIRST.load(core::sync::atomic::Ordering::Relaxed) {
        let n = windows_directory(&mut dir, SYSTEM_DIR);
        if let Some(r) = f(&dir[..n]) {
            return Some(r);
        }
    }
    if flags & where_flags != 0 {
        // Each when it is asked for (DEFAULT_DIRS: all three).
        let asked = |flag: usize| flags & (flag | SEARCH_DEFAULT_DIRS) != 0;
        if asked(SEARCH_APPLICATION_DIR)
            && let Some(r) = f(program)
        {
            return Some(r);
        }
        if asked(SEARCH_USER_DIRS) {
            for slot in 0..USER_DIRS {
                // SAFETY: under the loader lock.
                let len = unsafe {
                    let (user, len) = &(&*USER_DIR_LIST.0.get())[slot];
                    dir[..*len].copy_from_slice(&user[..*len]);
                    *len
                };
                if len != 0
                    && let Some(r) = f(&dir[..len])
                {
                    return Some(r);
                }
            }
        }
        if !asked(SEARCH_SYSTEM32) {
            return None;
        }
        let n = windows_directory(&mut dir, SYSTEM_DIR);
        return f(&dir[..n]);
    }
    if let Some(r) = f(program) {
        return Some(r);
    }
    // SAFETY: under the loader lock.
    let (own, current) = unsafe {
        let own = &*DLL_DIRECTORY.0.get();
        dir[..own.len].copy_from_slice(&own.path[..own.len]);
        (own.len, !own.set)
    };
    if own != 0
        && let Some(r) = f(&dir[..own])
    {
        return Some(r);
    }
    for under in [SYSTEM_DIR, b"\\System\\", b"\\"] {
        let n = windows_directory(&mut dir, under);
        if let Some(r) = f(&dir[..n]) {
            return Some(r);
        }
    }
    if current && let Some(r) = f(current_directory()) {
        return Some(r);
    }
    let mut at = 0;
    while let Some(n) = path_entry(&mut at, &mut dir) {
        if n != 0
            && let Some(r) = f(&dir[..n])
        {
            return Some(r);
        }
    }
    None
}

/// Maps `dll` (a file name) from the first place `search` finds it in;
/// returns its base.
fn map_dll(dll: &[u8], search: Search) -> Result<usize, u32> {
    let sub = match search {
        Search::Dir(dir) => return open_dll(dir, &[], dll),
        Search::Under(sub) => sub,
        Search::Default => &[],
    };
    // None when the DLL is not there.
    let try_dir = |dir: &[u16]| match open_dll(dir, sub, dll) {
        Err(STATUS_DLL_NOT_FOUND) => None,
        found => Some(found),
    };
    // LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: the directory of the DLL being
    // loaded, first, for every dependency of this load.
    // SAFETY: under the loader lock (as `map_dll` is).
    let (load, flags) = unsafe { (*LOAD_DIR.0.get(), *LOAD_FLAGS.0.get()) };
    if load.len != 0
        && let Some(found) = try_dir(&load.path[..load.len])
    {
        return found;
    }
    search_directories(flags, try_dir).unwrap_or(Err(STATUS_DLL_NOT_FOUND))
}

/// LoadLibraryExW's LOAD_LIBRARY_SEARCH_* flags (passed in LdrLoadDll's
/// DllPath with its low bit set).
const SEARCH_DLL_LOAD_DIR: usize = 0x100;
const SEARCH_APPLICATION_DIR: usize = 0x200;
const SEARCH_USER_DIRS: usize = 0x400;
const SEARCH_SYSTEM32: usize = 0x800;
const SEARCH_DEFAULT_DIRS: usize = 0x1000;

/// The search flags of the LdrLoadDll in progress (its dependencies are
/// searched the same way), under the loader lock.
struct LoadFlags(core::cell::UnsafeCell<usize>);

// SAFETY: used under the loader lock.
unsafe impl Sync for LoadFlags {}

static LOAD_FLAGS: LoadFlags = LoadFlags(core::cell::UnsafeCell::new(0));

/// LdrAddDllDirectory's directories (each ends with a backslash; length 0:
/// a free slot; a cookie is its slot + 1), under the loader lock.
const USER_DIRS: usize = 16;

struct UserDirs(core::cell::UnsafeCell<[([u16; MAX_PATH], usize); USER_DIRS]>);

// SAFETY: used under the loader lock.
unsafe impl Sync for UserDirs {}

static USER_DIR_LIST: UserDirs =
    UserDirs(core::cell::UnsafeCell::new([([0; MAX_PATH], 0); USER_DIRS]));

/// The directory LdrLoadDll's LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR adds in
/// front of the search for the dependencies of the DLL it loads (ends
/// with a backslash; empty: none), set for that call, under the loader
/// lock.
static LOAD_DIR: DllDirectory = DllDirectory(core::cell::UnsafeCell::new(NO_DIRECTORY));

/// SetDllDirectory's directory; `set`: it was called, if with an empty one
/// (the current directory is not searched then).
static DLL_DIRECTORY: DllDirectory = DllDirectory(core::cell::UnsafeCell::new(NO_DIRECTORY));

/// A directory DLLs are searched in: `len` units of `path`, ending with a
/// backslash (0: none), of which its setter gave `given`.
#[derive(Clone, Copy)]
struct Directory {
    path: [u16; MAX_PATH],
    len: usize,
    given: usize,
    set: bool,
}

const NO_DIRECTORY: Directory = Directory { path: [0; MAX_PATH], len: 0, given: 0, set: false };

impl Directory {
    /// Sets it to `text`, which has room for a backslash behind it.
    fn set(&mut self, text: &[u16]) {
        self.path[..text.len()].copy_from_slice(text);
        (self.given, self.len, self.set) = (text.len(), text.len(), true);
        if self.len != 0 && self.path[self.len - 1] != u16::from(b'\\') {
            self.path[self.len] = u16::from(b'\\');
            self.len += 1;
        }
    }
}

struct DllDirectory(core::cell::UnsafeCell<Directory>);

// SAFETY: used under the loader lock.
unsafe impl Sync for DllDirectory {}

/// Which file: FILE_ID_INFORMATION, the volume's serial number and the
/// file's 128-bit id on it.
type FileId = [u64; 3];

/// No file, or one that is not known.
const NO_FILE: FileId = [0; 3];

/// Which file the handle `h` has open.
fn file_id(h: usize) -> FileId {
    const FILE_ID_INFORMATION: u32 = 59;
    let (mut id, mut iosb) = (NO_FILE, [0usize; 2]);
    let len = core::mem::size_of::<FileId>() as u32;
    match NtQueryInformationFile(h, &mut iosb, id.as_mut_ptr().cast(), len, FILE_ID_INFORMATION) {
        STATUS_SUCCESS => id,
        _ => NO_FILE,
    }
}

/// Which file is at `dir` + `sub` + `name` (`NO_FILE`: none).
fn file_at(dir: &[u16], sub: &[u16], name: &[u16]) -> FileId {
    let mut path = NtPath::new();
    if path.set(dir, sub, name).is_err() {
        return NO_FILE;
    }
    let (mut file, mut iosb) = (0usize, [0usize; 2]);
    // FILE_READ_ATTRIBUTES | SYNCHRONIZE; shared with everything;
    // FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE.
    let opened = path.with_attributes(|a| NtOpenFile(&mut file, 0x10_0080, a, &mut iosb, 7, 0x60));
    if opened != STATUS_SUCCESS {
        return NO_FILE;
    }
    let id = file_id(file);
    NtClose(file);
    id
}

/// An NT path of a file, made from Win32 parts.
struct NtPath {
    units: [u16; 300],
    len: usize,
}

impl NtPath {
    fn new() -> NtPath {
        NtPath { units: [0; 300], len: 0 }
    }

    /// The path of `dir` + `sub` + `name` (`dir` and a non-empty `sub` end
    /// with a separator), as RtlDosPathNameToNtPathName makes it: `/` is
    /// `\\`, `.` and `..` are resolved, `\\\\?\\` stands for what
    /// follows it. An error if it is longer than any path gala keeps
    /// (MAX_PATH, with room for a `.` and `..` to come out).
    fn set(&mut self, dir: &[u16], sub: &[u16], name: &[u16]) -> Result<(), u32> {
        let (slash, at) = (u16::from(b'\\'), 4);
        let verbatim = matches!(dir, [a, b, c, d, ..]
            if *a == slash && *b == slash && *c == u16::from(b'?') && *d == slash);
        let dir = if verbatim { &dir[4..] } else { dir };
        let dirs = dir.len() + sub.len();
        if at + dirs + name.len() > self.units.len() {
            return Err(refuse(b"ntdll.dll!LdrLoadDll(path too long)", dirs + name.len()));
        }
        for (slot, &b) in self.units.iter_mut().zip(b"\\??\\") {
            *slot = u16::from(b);
        }
        for (slot, &c) in self.units[at..at + dirs].iter_mut().zip(dir.iter().chain(sub)) {
            *slot = if c == u16::from(b'/') { slash } else { c };
        }
        // A whole path in `dir` (its name with it) ends in no separator,
        // and has nothing to resolve.
        let whole = name.is_empty();
        let n = if whole { dirs } else { resolve_dots(&mut self.units[at..at + dirs]) };
        self.units[at + n..at + n + name.len()].copy_from_slice(name);
        self.len = at + n + name.len();
        Ok(())
    }

    /// The path as Win32 has it.
    fn win32(&self) -> &[u16] {
        &self.units[4..self.len]
    }

    /// `f` on OBJECT_ATTRIBUTES that name it, with a 32-bit program's
    /// System32 what it is for the loader (`arch::redirected`).
    fn with_attributes<R>(&self, f: impl FnOnce(&ObjectAttributes) -> R) -> R {
        let bytes = (self.len * 2) as u16;
        let name =
            UnicodeString { length: bytes, maximum_length: bytes, buffer: self.units.as_ptr() };
        let attributes = ObjectAttributes {
            length: core::mem::size_of::<ObjectAttributes>() as u32,
            root_directory: 0,
            object_name: &name,
            attributes: 0x40, // OBJ_CASE_INSENSITIVE
            security_descriptor: 0,
            security_quality_of_service: 0,
        };
        redirected(|| f(&attributes))
    }
}

/// The DLL `open_dll` opened last: its Win32 path and which file it is
/// (used under the loader lock, right after it returns).
struct LastFile {
    path: [u16; MAX_PATH],
    len: usize,
    file: FileId,
}

struct LastPath(core::cell::UnsafeCell<LastFile>);

// SAFETY: used under the loader lock.
unsafe impl Sync for LastPath {}

static LAST_PATH: LastPath =
    LastPath(core::cell::UnsafeCell::new(LastFile { path: [0; MAX_PATH], len: 0, file: NO_FILE }));

/// Which file `open_dll` opened last.
fn last_file() -> FileId {
    // SAFETY: under the loader lock (see `LastPath`).
    unsafe { (*LAST_PATH.0.get()).file }
}

/// Records `path` as the module's file (truncated to MAX_PATH), and which
/// file it is.
fn set_module_path(slot: usize, path: &[u16], file: FileId) {
    let n = path.len().min(MAX_PATH);
    with_modules(|m| {
        m[slot].path[..n].copy_from_slice(&path[..n]);
        m[slot].path_len = n;
        m[slot].file = file;
    });
    // The module is complete: into PEB.Ldr's lists.
    ldr_link(slot);
}

/// Resolves the `.` and `..` components of the absolute directory `dir`
/// (`C:\\a\\.\\b\\..\\` or `\\\\server\\share\\...`, backslashes, ending in
/// one) in place, as RtlGetFullPathName does: `.` goes, `..` takes the
/// component before it with it, never the drive or the share. Returns the
/// new length.
fn resolve_dots(dir: &mut [u16]) -> usize {
    let sep = u16::from(b'\\');
    let dot = u16::from(b'.');
    // The root that `..` never removes: `C:\` or `\\server\share\`.
    let root = if dir.len() >= 2 && dir[0] == sep && dir[1] == sep {
        let mut seps = 0;
        dir.iter()
            .position(|&c| {
                seps += usize::from(c == sep);
                seps == 4
            })
            .map_or(dir.len(), |i| i + 1)
    } else {
        dir.iter().position(|&c| c == sep).map_or(dir.len(), |i| i + 1)
    };
    let (mut read, mut write) = (root, root);
    while read < dir.len() {
        let end = dir[read..].iter().position(|&c| c == sep).map_or(dir.len(), |i| read + i);
        let part = read..end;
        let next = (end + 1).min(dir.len());
        if dir[part.clone()] == [dot] || part.is_empty() {
            // `.` (or an empty component): nothing.
        } else if dir[part.clone()] == [dot, dot] {
            // `..`: back to the separator before the last component.
            if write > root {
                write = dir[root..write - 1]
                    .iter()
                    .rposition(|&c| c == sep)
                    .map_or(root, |i| root + i + 1);
            }
        } else {
            dir.copy_within(read..next, write);
            write += next - read;
        }
        read = next;
    }
    write
}

/// Opens `dir` + `sub` + `dll` (`dir` and a non-empty `sub` end with a
/// backslash) and maps it.
fn open_dll(dir: &[u16], sub: &[u16], dll: &[u8]) -> Result<usize, u32> {
    let mut units = [0u16; MAX_COMPONENT + 4];
    let units_len = name_units(dll, &mut units);
    let mut path = NtPath::new();
    path.set(dir, sub, &units[..units_len])?;
    let (mut file, mut section, mut iosb) = (0usize, 0usize, [0usize; 2]);
    // GENERIC_READ | GENERIC_EXECUTE | SYNCHRONIZE; share read+delete;
    // FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE.
    let opened =
        path.with_attributes(|a| NtOpenFile(&mut file, 0xa010_0000, a, &mut iosb, 5, 0x60));
    if opened != STATUS_SUCCESS {
        return Err(STATUS_DLL_NOT_FOUND);
    }
    let win32 = path.win32();
    let n = win32.len().min(MAX_PATH);
    // SAFETY: under the loader lock (see `LastPath`).
    unsafe {
        let last = &mut *LAST_PATH.0.get();
        last.path[..n].copy_from_slice(&win32[..n]);
        known_as(&mut last.path[..n]);
        last.len = n;
        last.file = file_id(file);
    }
    // SECTION_ALL_ACCESS, PAGE_EXECUTE, SEC_IMAGE.
    let st = NtCreateSection(
        &mut section,
        0xf_001f,
        core::ptr::null(),
        core::ptr::null(),
        0x10,
        0x100_0000,
        file,
    );
    NtClose(file);
    // The section's own status (not a bad format: a kernel out of memory
    // says so, and LoadLibrary's error tells it apart).
    if st != STATUS_SUCCESS {
        return Err(st);
    }
    let (mut base, mut size) = (0usize, 0usize);
    // ViewShare, PAGE_READWRITE (image views take their own protections).
    let st =
        NtMapViewOfSection(section, -1, &mut base, 0, 0, core::ptr::null_mut(), &mut size, 1, 0, 4);
    NtClose(section);
    match st {
        STATUS_SUCCESS | STATUS_IMAGE_NOT_AT_BASE | STATUS_IMAGE_MACHINE_TYPE_MISMATCH => {}
        _ => return Err(st),
    }
    // Image sections take both kinds; an image of the other kind loads as
    // a module only if it is an IL-only .NET assembly (no code runs).
    if is_foreign(base) && !is_il_only(base) {
        NtUnmapViewOfSection(-1, base);
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }
    Ok(base)
}

/// Whether the image at `base` is not of this build's kind (PE32 for the
/// 64-bit ntdll, PE32+ for the 32-bit one).
fn is_foreign(base: usize) -> bool {
    rd32(base + rd32(base + 0x3c) as usize + 24) & 0xffff != NATIVE_MAGIC
}

/// Whether the image at `base` (of the other kind) is an IL-only .NET
/// assembly: its CLI header (data directory 14, at +96 + 14 * 8 in a PE32
/// optional header, +112 in a PE32+ one) has COMIMAGE_FLAGS_ILONLY (bit 0
/// of Flags, at +16). Windows loads these into processes of either kind;
/// nothing in them runs (no imports are bound, no entry point is called).
fn is_il_only(base: usize) -> bool {
    let optional = base + rd32(base + 0x3c) as usize + 24;
    let directories = if rd32(optional) & 0xffff == 0x10b { 96 } else { 112 };
    let cli = rd32(optional + directories + 14 * 8) as usize;
    cli != 0 && rd32(base + cli + 16) & 1 != 0
}

const STATUS_NO_MEMORY: u32 = 0xc000_0017;
const STATUS_PROCEDURE_NOT_FOUND: u32 = 0xc000_007a;
const STATUS_ORDINAL_NOT_FOUND: u32 = 0xc000_0138;
const STATUS_DLL_INIT_FAILED: u32 = 0xc000_0142;

/// Loaded modules (the JDK alone brings about 60 DLLs, most of them the
/// api-ms-win-* forwarders).
const MAX_MODULES: usize = 256;
pub(crate) const MODULE_COUNT: usize = MAX_MODULES;
/// DLLs one module imports from (ucrtbase alone imports from about 30
/// api-ms-win-core sets).
const MAX_DEPENDENCIES: usize = 64;
/// A module's base name in bytes: its file name (at most 255 UTF-16
/// units, a component's limit), lowercased, as UTF-8 (at most 3 bytes a
/// unit), with ".dll" appended.
const MAX_NAME: usize = 3 * MAX_COMPONENT + 4;
/// The longest file name a path's component may be (UTF-16 units).
const MAX_COMPONENT: usize = 255;
/// The longest module path kept.
const MAX_PATH: usize = 260;
/// Reference count of modules that are never unloaded (ntdll, the exe).
const PINNED: u32 = u32::MAX;

/// A loaded image: its base (0 for a free slot), reference count, base
/// name (lowercased, UTF-8), whether DllMain has seen DLL_PROCESS_ATTACH,
/// and the modules its imports hold references on.
#[derive(Clone, Copy)]
struct Module {
    base: usize,
    refs: u32,
    name: [u8; MAX_NAME],
    name_len: usize,
    attached: bool,
    /// DisableThreadLibraryCalls: no DLL_THREAD_* to its DllMain.
    no_thread_calls: bool,
    /// A context led to its file: the name it was asked for by is known in
    /// that context only, and its file's own name to nobody.
    redirected: bool,
    /// The file it was loaded from (a Win32 path, `C:\...`), and which file
    /// that is (`NO_FILE`: not asked yet).
    path: [u16; MAX_PATH],
    path_len: usize,
    file: FileId,
    dependencies: [usize; MAX_DEPENDENCIES],
    dependency_count: usize,
}

const FREE: Module = Module {
    base: 0,
    refs: 0,
    name: [0; MAX_NAME],
    name_len: 0,
    attached: false,
    no_thread_calls: false,
    redirected: false,
    path: [0; MAX_PATH],
    path_len: 0,
    file: NO_FILE,
    dependencies: [0; MAX_DEPENDENCIES],
    dependency_count: 0,
};

/// The loader lock: one thread at a time in the loader (loading,
/// unloading, thread notifications), recursively (DllMain may load DLLs).
/// Laid out as an RTL_CRITICAL_SECTION (DebugInfo, LockCount,
/// RecursionCount, OwningThread at +0x10, LockSemaphore, SpinCount), whose
/// address is PEB.LoaderLock (+0x110): programs read the owner from there
/// to tell whether they run under the loader lock (Crashpad's
/// IsThreadInLoaderLock, in Chromium's chrome_elf.dll). gala's loader only
/// uses the owner and the depth (touched only by the owner).
#[repr(C)]
struct LoaderLock {
    debug_info: usize,
    lock_count: i32,
    depth: core::sync::atomic::AtomicU32,
    owner: core::sync::atomic::AtomicUsize,
    semaphore: usize,
    spin_count: usize,
}

static LOADER_LOCK: LoaderLock = LoaderLock {
    debug_info: 0,
    lock_count: -1,
    depth: core::sync::atomic::AtomicU32::new(0),
    owner: core::sync::atomic::AtomicUsize::new(0),
    semaphore: 0,
    spin_count: 0,
};
static LOADER_OWNER: &core::sync::atomic::AtomicUsize = &LOADER_LOCK.owner;
static LOADER_DEPTH: &core::sync::atomic::AtomicU32 = &LOADER_LOCK.depth;

/// The program was started with the mitigation policy that has it take
/// the system's DLLs before others of their names (`system_first`).
static SYSTEM_FIRST: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Whether the image load policy says PreferSystem32Images. It counts as
/// the program was started: one that sets it itself changes nothing
/// (`mitigation_test`).
fn system_first() -> bool {
    const PROCESS_MITIGATION_POLICY: u32 = 52;
    const IMAGE_LOAD_POLICY: u32 = 10;
    const PREFER_SYSTEM32_IMAGES: u32 = 4;
    let mut info = [IMAGE_LOAD_POLICY, 0];
    let (to, len) = (info.as_mut_ptr().cast(), core::mem::size_of_val(&info) as u32);
    let got =
        NtQueryInformationProcess(-1, PROCESS_MITIGATION_POLICY, to, len, core::ptr::null_mut());
    got == STATUS_SUCCESS && info[1] & PREFER_SYSTEM32_IMAGES != 0
}

/// Set while the executable's imports are bound at startup.
static STARTUP: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Runs `f` holding the loader lock.
pub(crate) fn with_loader_lock<R>(f: impl FnOnce() -> R) -> R {
    loader_lock_enter();
    let r = f();
    loader_lock_leave();
    r
}

/// Takes the loader lock if this thread holds it already (one level
/// deeper) or no thread does: whether it was taken.
fn loader_lock_try_enter(me: usize) -> bool {
    use core::sync::atomic::Ordering;
    if LOADER_OWNER.load(Ordering::Acquire) == me {
        LOADER_DEPTH.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    if LOADER_OWNER.compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed).is_ok() {
        LOADER_DEPTH.store(1, Ordering::Relaxed);
        return true;
    }
    false
}

/// How long a wait for the loader lock goes on before the waiter
/// records whose it is (100 ns units: a second).
const LOADER_WAIT_SAY_AFTER: u64 = 10_000_000;

/// The loader lock's ledger rows: kind `waited`, named as gala_lock's
/// rows are (`<dll>!<what the lock guards>(<what happened>)`).
const LOADER_HELD_BY: &str = "ntdll.dll!loader lock(held by another thread)";
const LOADER_WAITED_FOR: &str = "ntdll.dll!loader lock(waited for it)";

/// KUSER_SHARED_DATA.InterruptTime (+0x08, a KSYSTEM_TIME: LowPart,
/// High1Time, High2Time), in 100 ns units since boot.
fn interrupt_time() -> u64 {
    loop {
        // SAFETY: KUSER_SHARED_DATA is mapped read-only at 0x7ffe0000 in
        // every process; the high part is read on both sides of the low
        // one, as the writer stores High2Time, LowPart, High1Time.
        let (high1, low, high2) = unsafe {
            (
                core::ptr::read_volatile(0x7ffe_000c as *const u32),
                core::ptr::read_volatile(0x7ffe_0008 as *const u32),
                core::ptr::read_volatile(0x7ffe_0010 as *const u32),
            )
        };
        if high1 == high2 {
            return (u64::from(high1) << 32) | u64::from(low);
        }
    }
}

/// Takes the loader lock, waiting for it (spinning, then yielding).
/// Since programs hold it too (LdrLockLoaderLock), a wait can be for a
/// thread that never lets go: past a second the waiter writes a
/// `waited` ledger row naming the holder, and one with the milliseconds
/// waited once it has the lock.
fn loader_lock_enter() {
    use core::sync::atomic::Ordering;
    let me = thread_id();
    let mut spins = 0u32;
    let mut since = None;
    let mut said = false;
    while !loader_lock_try_enter(me) {
        spins += 1;
        if spins < 100 {
            core::hint::spin_loop();
            continue;
        }
        let began = *since.get_or_insert_with(interrupt_time);
        if !said && interrupt_time().saturating_sub(began) >= LOADER_WAIT_SAY_AFTER {
            let holder = LOADER_OWNER.load(Ordering::Relaxed);
            GalaRecordMissing(LOADER_HELD_BY.as_ptr(), LOADER_HELD_BY.len(), 10, holder as u64);
            said = true;
        }
        NtYieldExecution();
    }
    if let (true, Some(began)) = (said, since) {
        let ms = interrupt_time().saturating_sub(began) / 10_000;
        GalaRecordMissing(LOADER_WAITED_FOR.as_ptr(), LOADER_WAITED_FOR.len(), 10, ms);
    }
}

/// Lets go of one level of the loader lock, which this thread holds.
fn loader_lock_leave() {
    use core::sync::atomic::Ordering;
    if LOADER_DEPTH.fetch_sub(1, Ordering::Relaxed) == 1 {
        LOADER_OWNER.store(0, Ordering::Release);
    }
}

/// LDR_LOCK_LOADER_LOCK_FLAG_RAISE_ON_ERRORS (and the unlock's flag of
/// the same value): an error is raised as an exception, not returned.
const LDR_LOCK_RAISE_ON_ERRORS: u32 = 1;
/// LDR_LOCK_LOADER_LOCK_FLAG_TRY_ONLY: take it only if that need not
/// wait.
const LDR_LOCK_TRY_ONLY: u32 = 2;
/// LDR_LOCK_LOADER_LOCK_DISPOSITION_LOCK_ACQUIRED, _NOT_ACQUIRED.
const LDR_LOCK_ACQUIRED: u32 = 1;
const LDR_LOCK_NOT_ACQUIRED: u32 = 2;
const STATUS_INVALID_PARAMETER_1: u32 = 0xc000_00ef;
const STATUS_INVALID_PARAMETER_2: u32 = 0xc000_00f0;
const STATUS_INVALID_PARAMETER_3: u32 = 0xc000_00f1;

/// Takes handed out by LdrLockLoaderLock, numbering its cookies.
static LOADER_TAKES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// A cookie for a take of the loader lock by thread `me`: the thread's
/// low 12 bits at bit 16, a take number (1-0xffff, so never 0, which
/// is "no cookie") below. Nothing above bit 27.
fn loader_cookie(me: usize) -> usize {
    let take = LOADER_TAKES.fetch_add(1, core::sync::atomic::Ordering::Relaxed) % 0xffff + 1;
    ((me & 0xfff) << 16) | take as usize
}

/// Whether `cookie` is one LdrLockLoaderLock gave thread `me` for a take
/// it still holds.
fn loader_cookie_valid(cookie: usize, me: usize) -> bool {
    use core::sync::atomic::Ordering;
    cookie >> 28 == 0
        && (cookie >> 16) & 0xfff == me & 0xfff
        && cookie & 0xffff != 0
        && LOADER_OWNER.load(Ordering::Acquire) == me
}

/// What LdrLockLoaderLock and LdrUnlockLoaderLock do with an error:
/// return it, or with RAISE_ON_ERRORS raise it.
fn loader_lock_error(flags: u32, status: u32) -> u32 {
    if flags & LDR_LOCK_RAISE_ON_ERRORS != 0 {
        raise_status(status);
    }
    status
}

/// RtlRaiseStatus's work: a noncontinuable exception `status` raised at
/// the caller.
fn raise_status(status: u32) -> ! {
    /// EXCEPTION_RECORD (x64: 152 bytes; x86: 80).
    #[repr(C)]
    struct ExceptionRecord {
        code: u32,
        flags: u32,
        record: usize,
        address: usize,
        count: u32,
        information: [usize; 15],
    }
    const EXCEPTION_NONCONTINUABLE: u32 = 1;
    let mut record = ExceptionRecord {
        code: status,
        flags: EXCEPTION_NONCONTINUABLE,
        record: 0,
        address: 0,
        count: 0,
        information: [0; 15],
    };
    #[cfg(target_arch = "x86")]
    seh::RtlRaiseException((&raw mut record).cast());
    #[cfg(not(target_arch = "x86"))]
    {
        unsafe extern "system" {
            /// seh.rs's (seh_arm64.rs's) assembly RtlRaiseException.
            fn RtlRaiseException(record: *mut u8);
        }
        // SAFETY: a complete EXCEPTION_RECORD on this stack.
        unsafe { RtlRaiseException((&raw mut record).cast()) };
    }
    // A noncontinuable exception is never resumed.
    NtTerminateProcess(-1, status);
    loop {
        core::hint::spin_loop();
    }
}

/// LdrLockLoaderLock(Flags, *Disposition, *Cookie): takes the loader
/// lock -- the one the loader holds while it changes PEB.Ldr's lists and
/// runs DllMains -- for the caller, recursively. Both outputs are zeroed
/// first. Flags: RAISE_ON_ERRORS (errors raised, not returned) and
/// TRY_ONLY (not taken if another thread holds it: Disposition
/// LOCK_NOT_ACQUIRED, STATUS_SUCCESS, no cookie); any other flag is
/// STATUS_INVALID_PARAMETER_1, a missing Cookie
/// STATUS_INVALID_PARAMETER_3, TRY_ONLY without a Disposition
/// STATUS_INVALID_PARAMETER_2 (the argument checks of Wine's
/// test_LdrLockLoaderLock, which records Windows'). Taken: Disposition
/// LOCK_ACQUIRED (it is optional without TRY_ONLY) and a cookie for
/// LdrUnlockLoaderLock.
///
/// # Safety
/// `disposition` and `cookie` must each be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LdrLockLoaderLock(
    flags: u32,
    disposition: *mut u32,
    cookie: *mut usize,
) -> u32 {
    // SAFETY: the caller's outputs, each null or writable.
    unsafe {
        if !disposition.is_null() {
            disposition.write(0);
        }
        if !cookie.is_null() {
            cookie.write(0);
        }
    }
    if flags & !(LDR_LOCK_RAISE_ON_ERRORS | LDR_LOCK_TRY_ONLY) != 0 {
        return loader_lock_error(flags, STATUS_INVALID_PARAMETER_1);
    }
    if cookie.is_null() {
        return loader_lock_error(flags, STATUS_INVALID_PARAMETER_3);
    }
    if flags & LDR_LOCK_TRY_ONLY != 0 && disposition.is_null() {
        return loader_lock_error(flags, STATUS_INVALID_PARAMETER_2);
    }
    let me = thread_id();
    if flags & LDR_LOCK_TRY_ONLY != 0 {
        if !loader_lock_try_enter(me) {
            // SAFETY: checked non-null above.
            unsafe { disposition.write(LDR_LOCK_NOT_ACQUIRED) };
            return STATUS_SUCCESS;
        }
    } else {
        loader_lock_enter();
    }
    // SAFETY: as above.
    unsafe {
        if !disposition.is_null() {
            disposition.write(LDR_LOCK_ACQUIRED);
        }
        cookie.write(loader_cookie(me));
    }
    STATUS_SUCCESS
}

/// LdrUnlockLoaderLock(Flags, Cookie): lets go of one take of the loader
/// lock, the one LdrLockLoaderLock gave `cookie` for. A zero cookie (a
/// TRY_ONLY take that did not get it) is nothing to do; a cookie that is
/// not this thread's, or given while this thread holds nothing, is
/// STATUS_INVALID_PARAMETER_2 and lets nothing go; a flag other than
/// RAISE_ON_ERRORS is STATUS_INVALID_PARAMETER_1.
#[unsafe(no_mangle)]
pub extern "system" fn LdrUnlockLoaderLock(flags: u32, cookie: usize) -> u32 {
    if flags & !LDR_LOCK_RAISE_ON_ERRORS != 0 {
        return loader_lock_error(flags, STATUS_INVALID_PARAMETER_1);
    }
    if cookie == 0 {
        return STATUS_SUCCESS;
    }
    if !loader_cookie_valid(cookie, thread_id()) {
        return loader_lock_error(flags, STATUS_INVALID_PARAMETER_2);
    }
    loader_lock_leave();
    STATUS_SUCCESS
}

/// LIST_ENTRY.
#[repr(C)]
#[derive(Clone, Copy)]
struct ListEntry {
    flink: usize,
    blink: usize,
}

/// Padding words of the x64 layouts (UNICODE_STRING's after the lengths,
/// LDR_DATA_TABLE_ENTRY's after SizeOfImage); none in the x86 ones.
const PAD: usize = if PTR == 8 { 1 } else { 0 };

/// UNICODE_STRING (lengths in bytes, padding on x64, the buffer).
#[repr(C)]
#[derive(Clone, Copy)]
struct UnicodeStr {
    length: u16,
    maximum: u16,
    pad: [u32; PAD],
    buffer: usize,
}

/// PEB_LDR_DATA (x64: 0x58 bytes; x86: 0x30), what PEB.Ldr points at.
#[repr(C)]
struct LdrData {
    length: u32,
    initialized: u32,
    ss_handle: usize,
    load_order: ListEntry,
    memory_order: ListEntry,
    init_order: ListEntry,
    entry_in_progress: usize,
    shutdown_in_progress: u32,
    shutdown_thread: usize,
}

/// LDR_DATA_TABLE_ENTRY, the fields up to TimeDateStamp (x64: +0x80;
/// x86: +0x44).
#[repr(C)]
#[derive(Clone, Copy)]
struct LdrEntry {
    load_order: ListEntry,
    memory_order: ListEntry,
    init_order: ListEntry,
    dll_base: usize,
    entry_point: usize,
    size_of_image: u32,
    pad: [u32; PAD],
    full_name: UnicodeStr,
    base_name: UnicodeStr,
    flags: u32,
    load_count: u16,
    tls_index: u16,
    hash_links: ListEntry,
    time_date_stamp: u32,
    pad2: u32,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(core::mem::size_of::<LdrData>() == 0x58);
    assert!(core::mem::offset_of!(LdrEntry, full_name) == 0x48);
    assert!(core::mem::offset_of!(LdrEntry, time_date_stamp) == 0x80);
};
#[cfg(target_arch = "x86")]
const _: () = {
    assert!(core::mem::size_of::<LdrData>() == 0x30);
    assert!(core::mem::offset_of!(LdrEntry, full_name) == 0x24);
    assert!(core::mem::offset_of!(LdrEntry, time_date_stamp) == 0x44);
};

const NO_LIST: ListEntry = ListEntry { flink: 0, blink: 0 };
const NO_STRING: UnicodeStr = UnicodeStr { length: 0, maximum: 0, pad: [0; PAD], buffer: 0 };
const NO_ENTRY: LdrEntry = LdrEntry {
    load_order: NO_LIST,
    memory_order: NO_LIST,
    init_order: NO_LIST,
    dll_base: 0,
    entry_point: 0,
    size_of_image: 0,
    pad: [0; PAD],
    full_name: NO_STRING,
    base_name: NO_STRING,
    flags: 0,
    load_count: 0,
    tls_index: 0,
    hash_links: NO_LIST,
    time_date_stamp: 0,
    pad2: 0,
};

/// The loader's lists as Windows keeps them (PEB.Ldr), for code that walks
/// them: debuggers, crash reporters (Crashpad's handler reads a crashed
/// process's InLoadOrderModuleList to list its modules), module
/// enumeration. One entry per module slot, in ntdll's own data (so in the
/// process's memory, where another process can read it): the executable
/// first in load order, then ntdll, then each DLL as it is mapped; in
/// initialization order each DLL as its DllMain is first called (ntdll
/// first, the executable never). Changed under the loader lock only.
struct Ldr(core::cell::UnsafeCell<(LdrData, [LdrEntry; MAX_MODULES])>);

// SAFETY: as `Modules`.
unsafe impl Sync for Ldr {}

static LDR: Ldr = Ldr(core::cell::UnsafeCell::new((
    LdrData {
        length: core::mem::size_of::<LdrData>() as u32,
        initialized: 0,
        ss_handle: 0,
        load_order: NO_LIST,
        memory_order: NO_LIST,
        init_order: NO_LIST,
        entry_in_progress: 0,
        shutdown_in_progress: 0,
        shutdown_thread: 0,
    },
    [NO_ENTRY; MAX_MODULES],
)));

/// The list heads and entries (under the loader lock).
fn ldr() -> &'static mut (LdrData, [LdrEntry; MAX_MODULES]) {
    // SAFETY: changed under the loader lock or before a second thread.
    unsafe { &mut *LDR.0.get() }
}

/// Makes the list heads empty (pointing at themselves) and PEB.Ldr point
/// at them.
fn ldr_init() {
    let (data, _) = ldr();
    for head in [&mut data.load_order, &mut data.memory_order, &mut data.init_order] {
        let me = head as *mut ListEntry as usize;
        *head = ListEntry { flink: me, blink: me };
    }
    // SAFETY: PEB.Ldr, written by this loader only.
    unsafe { ((peb() + PEB_LDR) as *mut usize).write(data as *mut LdrData as usize) };
}

/// Puts `entry` last in the list at `head`.
fn list_append(head: *mut ListEntry, entry: *mut ListEntry) {
    // SAFETY: a list head and an entry of `LDR`, under the loader lock.
    unsafe {
        let last = (*head).blink as *mut ListEntry;
        (*entry).flink = head as usize;
        (*entry).blink = last as usize;
        (*last).flink = entry as usize;
        (*head).blink = entry as usize;
    }
}

/// Takes `entry` out of its list (if it is in one).
fn list_remove(entry: *mut ListEntry) {
    // SAFETY: an entry of `LDR`, under the loader lock.
    unsafe {
        if (*entry).flink == 0 {
            return;
        }
        let (prev, next) = ((*entry).blink as *mut ListEntry, (*entry).flink as *mut ListEntry);
        (*prev).flink = next as usize;
        (*next).blink = prev as usize;
        *entry = NO_LIST;
    }
}

/// Fills slot `slot`'s entry from its module (base, image size, entry
/// point, time stamp, the file's full and base names) and appends it to
/// the load and memory order lists.
fn ldr_link(slot: usize) {
    let (base, refs) = with_modules(|m| (m[slot].base, m[slot].refs));
    let (path, len) = with_modules(|m| (m[slot].path.as_ptr() as usize, m[slot].path_len));
    let (data, entries) = ldr();
    let e = &mut entries[slot];
    list_remove(&mut e.load_order);
    list_remove(&mut e.memory_order);
    list_remove(&mut e.init_order);
    let pe = base + rd32(base + 0x3c) as usize;
    let entry = rd32(pe + 24 + 16) as usize;
    // SAFETY: the module's path, `len` units in its slot.
    let units = unsafe { core::slice::from_raw_parts(path as *const u16, len) };
    let file = units.iter().rposition(|&c| c == u16::from(b'\\')).map_or(0, |i| i + 1);
    *e = LdrEntry {
        dll_base: base,
        entry_point: if entry == 0 { 0 } else { base + entry },
        size_of_image: rd32(pe + 24 + 56),
        full_name: UnicodeStr {
            length: (2 * len) as u16,
            maximum: (2 * len) as u16,
            pad: [0; PAD],
            buffer: path,
        },
        base_name: UnicodeStr {
            length: (2 * (len - file)) as u16,
            maximum: (2 * (len - file)) as u16,
            pad: [0; PAD],
            buffer: path + 2 * file,
        },
        load_count: if refs == PINNED { u16::MAX } else { refs.min(0xfffe) as u16 },
        time_date_stamp: rd32(pe + 8),
        ..NO_ENTRY
    };
    list_append(&mut data.load_order, &mut e.load_order);
    list_append(&mut data.memory_order, &mut e.memory_order);
}

/// Appends slot `slot`'s entry to the initialization order list (its
/// DllMain is about to run for the first time).
fn ldr_initialized(slot: usize) {
    let (data, entries) = ldr();
    if entries[slot].init_order.flink == 0 && entries[slot].dll_base != 0 {
        list_append(&mut data.init_order, &mut entries[slot].init_order);
    }
}

/// Takes slot `slot`'s entry out of the lists (its module is unloaded).
fn ldr_unlink(slot: usize) {
    let (_, entries) = ldr();
    let e = &mut entries[slot];
    list_remove(&mut e.load_order);
    list_remove(&mut e.memory_order);
    list_remove(&mut e.init_order);
    *e = NO_ENTRY;
}

/// RTL_UNLOAD_EVENT_TRACE (x64: 104 bytes; x86: 92): one unloaded module.
#[repr(C)]
#[derive(Clone, Copy)]
struct UnloadEvent {
    base: usize,
    size_of_image: usize,
    sequence: u32,
    time_date_stamp: u32,
    checksum: u32,
    image_name: [u16; 32],
    version: [u32; 2],
}

const _: () = assert!(core::mem::size_of::<UnloadEvent>() == if PTR == 8 { 104 } else { 92 });

/// How many unloads the trace keeps (the newest replace the oldest).
const UNLOAD_EVENTS: usize = 64;

const NO_UNLOAD: UnloadEvent = UnloadEvent {
    base: 0,
    size_of_image: 0,
    sequence: 0,
    time_date_stamp: 0,
    checksum: 0,
    image_name: [0; 32],
    version: [0; 2],
};

/// The unload event trace (RtlGetUnloadEventTrace/Ex): the element size
/// and count, the pointer to the array (NULL until the first unload, as
/// on Windows), the array, the next sequence number. Changed under the
/// loader lock; another process reads it (Crashpad's reports list the
/// unloaded modules).
struct UnloadTrace(core::cell::UnsafeCell<(u32, u32, usize, [UnloadEvent; UNLOAD_EVENTS], u32)>);

// SAFETY: as `Modules`.
unsafe impl Sync for UnloadTrace {}

static UNLOADS: UnloadTrace = UnloadTrace(core::cell::UnsafeCell::new((
    core::mem::size_of::<UnloadEvent>() as u32,
    UNLOAD_EVENTS as u32,
    0,
    [NO_UNLOAD; UNLOAD_EVENTS],
    0,
)));

/// Records the unload of the module in `slot` (its image still mapped).
fn record_unload(slot: usize) {
    let (base, path, len) =
        with_modules(|m| (m[slot].base, m[slot].path.as_ptr() as usize, m[slot].path_len));
    // SAFETY: under the loader lock (see `UnloadTrace`).
    let trace = unsafe { &mut *UNLOADS.0.get() };
    let pe = base + rd32(base + 0x3c) as usize;
    // SAFETY: the module's path, `len` units in its slot.
    let units = unsafe { core::slice::from_raw_parts(path as *const u16, len) };
    let file = units.iter().rposition(|&c| c == u16::from(b'\\')).map_or(0, |i| i + 1);
    let mut event = UnloadEvent {
        base,
        size_of_image: rd32(pe + 24 + 56) as usize,
        sequence: trace.4,
        time_date_stamp: rd32(pe + 8),
        checksum: rd32(pe + 24 + 64),
        ..NO_UNLOAD
    };
    for (d, &c) in event.image_name[..31].iter_mut().zip(&units[file..]) {
        *d = c;
    }
    let i = trace.4 as usize % UNLOAD_EVENTS;
    trace.3[i] = event;
    trace.4 = trace.4.wrapping_add(1);
    trace.2 = trace.3.as_ptr() as usize;
}

/// RtlGetUnloadEventTraceEx(*ElementSize, *ElementCount, *EventTrace):
/// where the element size, the count and the pointer to the array of the
/// last unloaded modules are (as documented; the pointer is NULL until a
/// module is unloaded).
///
/// # Safety
/// The outputs must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RtlGetUnloadEventTraceEx(
    size: *mut *mut u32,
    count: *mut *mut u32,
    trace: *mut *mut usize,
) {
    let t = UNLOADS.0.get();
    // SAFETY: the caller's outputs; addresses of the static's fields.
    unsafe {
        if !size.is_null() {
            *size = &raw mut (*t).0;
        }
        if !count.is_null() {
            *count = &raw mut (*t).1;
        }
        if !trace.is_null() {
            *trace = &raw mut (*t).2;
        }
    }
}

/// RtlGetUnloadEventTrace: the array of the last unloaded modules.
#[unsafe(no_mangle)]
pub extern "system" fn RtlGetUnloadEventTrace() -> *mut u8 {
    // SAFETY: the static's array.
    unsafe { (*UNLOADS.0.get()).3.as_mut_ptr().cast() }
}

struct Modules(core::cell::UnsafeCell<[Module; MAX_MODULES]>);

// SAFETY: used under the loader lock (`with_loader_lock`), or before a
// second thread exists.
unsafe impl Sync for Modules {}

static MODULES: Modules = Modules(core::cell::UnsafeCell::new([FREE; MAX_MODULES]));

/// Runs `f` on the module table. `f` must not call back into the loader
/// (no DllMain calls inside).
fn with_modules<R>(f: impl FnOnce(&mut [Module; MAX_MODULES]) -> R) -> R {
    // SAFETY: single-threaded (see `Modules`), and `f` does not re-enter.
    f(unsafe { &mut *MODULES.0.get() })
}

/// The base of the loaded image containing `pc`, if any.
pub(crate) fn image_of(pc: usize) -> Option<usize> {
    with_modules(|m| {
        m.iter().find_map(|module| {
            let base = module.base;
            if base == 0 || pc < base {
                return None;
            }
            let size = rd32(base + rd32(base + 0x3c) as usize + 24 + 56) as usize; // SizeOfImage (PE32 and PE32+)
            (pc < base + size).then_some(base)
        })
    })
}

/// RtlPcToFileHeader(PcValue, *BaseOfImage): the base of the image
/// containing `pc` (also stored), or null.
///
/// # Safety
/// `base` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RtlPcToFileHeader(pc: usize, base: *mut usize) -> usize {
    let found = image_of(pc).unwrap_or(0);
    if !base.is_null() {
        // SAFETY: the caller's output pointer.
        unsafe { *base = found };
    }
    found
}

/// The slot of the module known by the bare name `name` (normalized): one
/// a context led to is not.
fn find_module(name: &[u8]) -> Option<usize> {
    with_modules(|m| {
        m.iter().position(|m| m.base != 0 && !m.redirected && &m.name[..m.name_len] == name)
    })
}

/// The module mapped from the file `id`, whatever the path that led to it:
/// Windows knows a module by its file, so a short name, another hard link
/// or a 32-bit program's `System32` are the module they lead to
/// (`loader_test`). Which files the program and ntdll are is asked when it
/// first matters, the kernel having mapped them: with `name` given, only
/// of one that has it (a load would ask for both in every process).
fn find_module_of(id: &FileId, name: Option<&[u8]>) -> Option<usize> {
    if *id == NO_FILE {
        return None;
    }
    let own_path = |slot: usize| {
        let (path, n) = with_modules(|m| (m[slot].path, m[slot].path_len));
        file_at(&path[..n], &[], &[])
    };
    (0..MAX_MODULES).find(|&slot| {
        let unknown = with_modules(|m| {
            let m = &m[slot];
            m.base != 0 && m.file == NO_FILE && name.is_none_or(|n| n == &m.name[..m.name_len])
        });
        if unknown {
            let file = own_path(slot);
            with_modules(|m| m[slot].file = file);
        }
        // A deleted file's number is given to another one: the module's own
        // path must still lead to it.
        with_modules(|m| m[slot].base != 0 && m[slot].file == *id) && own_path(slot) == *id
    })
}

/// The loaded module mapped from `dir` (a path-qualified load's
/// directory, ending in a backslash) and `name` (normalized): the same
/// file, compared as Windows compares paths (case-insensitively, `/` as
/// `\`, `.` and `..` resolved). Another directory's DLL of that name is
/// another module.
fn find_module_at(dir: &[u16], name: &[u8]) -> Option<usize> {
    let mut units = [0u16; MAX_COMPONENT + 4];
    let units_len = name_units(name, &mut units);
    let mut want = [0u16; MAX_PATH];
    if dir.len() + units_len > want.len() {
        return None;
    }
    for (slot, &c) in want.iter_mut().zip(dir) {
        *slot = if c == u16::from(b'/') { u16::from(b'\\') } else { c };
    }
    let n = resolve_dots(&mut want[..dir.len()]);
    want[n..n + units_len].copy_from_slice(&units[..units_len]);
    let want = &want[..n + units_len];
    let fold = |c: u16| if (u16::from(b'A')..=u16::from(b'Z')).contains(&c) { c + 32 } else { c };
    with_modules(|m| {
        m.iter().position(|m| {
            m.base != 0
                && &m.name[..m.name_len] == name
                && m.path_len == want.len()
                && m.path[..m.path_len].iter().zip(want).all(|(&a, &b)| fold(a) == fold(b))
        })
    })
}

/// Records a new module; returns its slot.
fn add_module(name: &[u8], base: usize, refs: u32) -> Result<usize, u32> {
    if name.len() > MAX_NAME {
        return Err(STATUS_DLL_NOT_FOUND);
    }
    with_modules(|m| {
        let Some(i) = m.iter().position(|m| m.base == 0) else {
            let what = b"ntdll.dll!LdrLoadDll(module table full)";
            GalaRecordMissing(what.as_ptr(), what.len(), 2, MAX_MODULES as u64);
            return Err(STATUS_NO_MEMORY);
        };
        m[i] = Module { base, refs, name_len: name.len(), ..FREE };
        m[i].name[..name.len()].copy_from_slice(name);
        Ok(i)
    })
}

/// Records why the loader refused a module name or path, with a detail
/// (its length), in the ledger: such a refusal is never silent.
fn refuse(what: &[u8], detail: usize) -> u32 {
    GalaRecordMissing(what.as_ptr(), what.len(), 2, detail as u64);
    STATUS_DLL_NOT_FOUND
}

/// A module's normalized name: the file part of `path` (its last
/// component; the directories before it may hold any character and be of
/// any length), lowercased, as UTF-8, with ".dll" appended if it has no
/// extension. A file name over 255 units (no file system has one) or one
/// that is not UTF-16 (an unpaired surrogate) is refused, with a ledger
/// row.
fn normalize(path: impl Iterator<Item = u16>, out: &mut [u8; MAX_NAME]) -> Result<usize, u32> {
    let mut part = [0u16; MAX_COMPONENT];
    let (mut n, mut over) = (0usize, 0usize);
    for c in path {
        if c == u16::from(b'\\') || c == u16::from(b'/') {
            (n, over) = (0, 0);
            continue;
        }
        match part.get_mut(n) {
            Some(slot) => {
                *slot = c;
                n += 1;
            }
            None => over += 1,
        }
    }
    if over != 0 {
        return Err(refuse(b"ntdll.dll!LdrLoadDll(file name over 255 characters)", n + over));
    }
    let mut len = 0;
    // A dot at the end says that the name has no extension, and is not part
    // of it (LoadLibrary's documentation).
    let mut dot = n > 1 && part[n - 1] == u16::from(b'.');
    if dot {
        n -= 1;
    }
    for c in char::decode_utf16(part[..n].iter().copied()) {
        let Ok(c) = c else {
            return Err(refuse(b"ntdll.dll!LdrLoadDll(file name not UTF-16)", n));
        };
        // Windows compares module names without case: one lowercase form
        // for each (a character whose lowercase is several stays as it is).
        let mut lower = c.to_lowercase();
        let c = match (lower.next(), lower.next()) {
            (Some(l), None) => l,
            _ => c,
        };
        dot |= c == '.';
        len += c.encode_utf8(&mut out[len..]).len();
    }
    if !dot {
        out[len..len + 4].copy_from_slice(b".dll");
        len += 4;
    }
    if let Some(host) = api_set_host(&out[..len]) {
        out[..host.len()].copy_from_slice(host);
        len = host.len();
    }
    Ok(len)
}

/// A normalized name's UTF-16 form, for a path (`out` holds MAX_COMPONENT
/// + 4 units, as many as a name has); its length.
fn name_units(name: &[u8], out: &mut [u16]) -> usize {
    let text = core::str::from_utf8(name).unwrap_or("");
    let mut n = 0;
    for (slot, c) in out.iter_mut().zip(text.encode_utf16()) {
        *slot = c;
        n += 1;
    }
    n
}

/// RtlDllShutdownInProgress: whether the process is shutting down (DLLs
/// get DLL_PROCESS_DETACH with a non-null reserved argument then). gala's
/// ExitProcess does not call DLLs back yet, so never.
#[unsafe(no_mangle)]
pub extern "system" fn RtlDllShutdownInProgress() -> u8 {
    0
}

/// The process's placeholder compatibility mode (PHCM_*; 0 is the
/// application default). gala's files have no placeholders, so it only
/// matters as a value read back.
static PLACEHOLDER_MODE: core::sync::atomic::AtomicI8 = core::sync::atomic::AtomicI8::new(0);

#[unsafe(no_mangle)]
pub extern "system" fn RtlQueryProcessPlaceholderCompatibilityMode() -> i8 {
    PLACEHOLDER_MODE.load(core::sync::atomic::Ordering::Relaxed)
}

/// RtlSetProcessPlaceholderCompatibilityMode: the previous mode, or
/// PHCM_ERROR_INVALID_PARAMETER (-1) for a mode outside 0..=2.
#[unsafe(no_mangle)]
pub extern "system" fn RtlSetProcessPlaceholderCompatibilityMode(mode: i8) -> i8 {
    if !(0..=2).contains(&mode) {
        return -1;
    }
    PLACEHOLDER_MODE.swap(mode, core::sync::atomic::Ordering::Relaxed)
}

/// The core API sets Windows' schema does not give kernelbase (as Wine's
/// apisetschema.spec lists them), by contract name up to its level, and
/// their hosts; gala's ole32 stands in for combase, coml2 and wintypes.
const CORE_HOSTS: &[(&[u8], &[u8])] = &[
    (b"core-apiquery-l1-", b"ntdll.dll"),
    (b"core-rtlsupport-l1-", b"ntdll.dll"),
    (b"core-xstate-l1-", b"ntdll.dll"),
    (b"core-appinit-l1-", b"kernel32.dll"),
    (b"core-atoms-l1-", b"kernel32.dll"),
    (b"core-calendar-l1-", b"kernel32.dll"),
    (b"core-console-ansi-l2-", b"kernel32.dll"),
    (b"core-file-ansi-l1-", b"kernel32.dll"),
    (b"core-file-ansi-l2-", b"kernel32.dll"),
    (b"core-firmware-l1-", b"kernel32.dll"),
    (b"core-heap-obsolete-l1-", b"kernel32.dll"),
    (b"core-io-l1-", b"kernel32.dll"),
    (b"core-job-l2-", b"kernel32.dll"),
    (b"core-kernel32-legacy-ansi-l1-", b"kernel32.dll"),
    (b"core-kernel32-legacy-l1-", b"kernel32.dll"),
    (b"core-kernel32-private-l1-", b"kernel32.dll"),
    (b"core-localization-ansi-l1-", b"kernel32.dll"),
    (b"core-namedpipe-ansi-l1-", b"kernel32.dll"),
    (b"core-namespace-ansi-l1-", b"kernel32.dll"),
    (b"core-privateprofile-l1-", b"kernel32.dll"),
    (b"core-processenvironment-ansi-l1-", b"kernel32.dll"),
    (b"core-processsecurity-l1-", b"kernel32.dll"),
    (b"core-processthreads-l1-", b"kernel32.dll"),
    (b"core-processtopology-obsolete-l1-", b"kernel32.dll"),
    (b"core-sidebyside-ansi-l1-", b"kernel32.dll"),
    (b"core-string-obsolete-l1-", b"kernel32.dll"),
    (b"core-synch-ansi-l1-", b"kernel32.dll"),
    (b"core-toolhelp-l1-", b"kernel32.dll"),
    (b"core-ums-l1-", b"kernel32.dll"),
    (b"core-util-l1-", b"kernel32.dll"),
    (b"core-registry-l2-", b"advapi32.dll"),
    (b"core-registry-private-l1-", b"advapi32.dll"),
    (b"core-shutdown-ansi-l1-", b"advapi32.dll"),
    (b"core-shutdown-l1-", b"advapi32.dll"),
    (b"core-sysinfo-l2-", b"advapi32.dll"),
    (b"core-com-", b"ole32.dll"),
    (b"core-marshal-l1-", b"ole32.dll"),
    (b"core-winrt-", b"ole32.dll"),
    (b"core-crt-", b"msvcrt.dll"),
    (b"core-multipleproviderrouter-l1-", b"mpr.dll"),
    (b"core-featurestaging-l1-", b"shcore.dll"),
    (b"core-slapi-l1-", b"slc.dll"),
    (b"core-biplmapi-", b"twinapi.appcore.dll"),
    (b"core-biptcltapi-", b"twinapi.appcore.dll"),
    (b"core-psm-", b"twinapi.appcore.dll"),
];

/// The DLL implementing API set `name` (`api-ms-win-...`, normalized), as
/// Windows' API set schema maps these contract names to the DLLs that
/// implement them (whatever files of those names exist): the core sets to
/// kernelbase but those of CORE_HOSTS, the C runtime sets to ucrtbase,
/// the app model's runtime sets to kernelbase; gala keeps the rest
/// coarse: security, eventing and services are advapi32; other names are
/// looked up as files.
fn api_set_host(name: &[u8]) -> Option<&'static [u8]> {
    let set = name.strip_prefix(b"api-ms-win-")?;
    let host: &[u8] = if set.starts_with(b"crt-") {
        b"ucrtbase.dll"
    } else if set.starts_with(b"core-") {
        CORE_HOSTS.iter().find(|(p, _)| set.starts_with(p)).map_or(b"kernelbase.dll", |&(_, h)| h)
    } else if ["security-", "eventing-", "service-"].iter().any(|p| set.starts_with(p.as_bytes())) {
        b"advapi32.dll"
    } else if set.starts_with(b"shcore-") {
        b"shcore.dll"
    } else if set.starts_with(b"power-") {
        b"powrprof.dll"
    } else if set.starts_with(b"appmodel-runtime-") {
        // The app model's queries (AppPolicy*, GetCurrentPackage*): the
        // schema's host for l1-1-2 is kernelbase (Wine's
        // apisetschema.spec), which forwards them to kernel32.
        b"kernelbase.dll"
    } else {
        // Other sets are looked up as files, except the downlevel ones,
        // which name the DLL that implements them
        // (api-ms-win-downlevel-shell32-l1-1-0: CommandLineToArgvW).
        let rest = set.strip_prefix(b"downlevel-")?;
        const DOWNLEVEL: [&[u8]; 8] = [
            b"kernel32",
            b"advapi32",
            b"user32",
            b"shell32",
            b"shlwapi",
            b"ole32",
            b"oleaut32",
            b"version",
        ];
        const HOSTS: [&[u8]; 8] = [
            b"kernel32.dll",
            b"advapi32.dll",
            b"user32.dll",
            b"shell32.dll",
            b"shlwapi.dll",
            b"ole32.dll",
            b"oleaut32.dll",
            b"version.dll",
        ];
        let i = DOWNLEVEL
            .iter()
            .position(|d| rest.starts_with(d) && rest.get(d.len()) == Some(&b'-'))?;
        HOSTS[i]
    };
    Some(host)
}

/// The entry point of the image at `base`, if it has one.
fn entry_point(base: usize) -> Option<extern "system" fn(usize, u32, usize) -> i32> {
    let rva = rd32(base + rd32(base + 0x3c) as usize + 24 + 16) as usize;
    // SAFETY: the image's entry point (DllMain signature for a DLL).
    (rva != 0).then(|| unsafe {
        core::mem::transmute::<usize, extern "system" fn(usize, u32, usize) -> i32>(base + rva)
    })
}

/// Loads the DLL `name` (normalized) or takes another reference on it. A
/// bare name is first what the active contexts say it is.
fn load_module(name: &[u8], search: Search) -> Result<usize, u32> {
    if let Search::Default = search {
        let mut path = [0u16; MAX_PATH];
        let n = contexts::redirect(name, &mut path)?;
        if n != 0 {
            return load_redirected(name, &path[..n]);
        }
    }
    load_from(name, search, None)
}

/// Loads the file at `path`, which a context names for the bare name
/// `asked`: that file or none. The directories a name is searched in do
/// not count, whatever they hold.
#[inline(never)] // its buffer is off the stack of every other load
fn load_redirected(asked: &[u8], path: &[u16]) -> Result<usize, u32> {
    let mut file = [0u8; MAX_NAME];
    let (dir, n) = split_path(path, &mut file)?;
    load_from(&file[..n], Search::Dir(dir), Some(asked))
}

/// A path's directory (with its last separator), and its file's name
/// normalized in `file`: that one's length.
fn split_path<'a>(path: &'a [u16], file: &mut [u8; MAX_NAME]) -> Result<(&'a [u16], usize), u32> {
    let dir = path.iter().rposition(|&c| c == u16::from(b'\\')).map_or(0, |i| i + 1);
    Ok((&path[..dir], normalize(path[dir..].iter().copied(), file)?))
}

/// Another reference on the module in `slot`.
fn take(slot: usize) -> usize {
    with_modules(|m| {
        if m[slot].refs != PINNED {
            m[slot].refs += 1;
        }
    });
    slot
}

/// Records that the DLL `name` did not load. Gaps are never silent: the
/// ledger names the DLL, and tells one that is nowhere from one that is
/// there and unusable (an empty file, an image of the wrong kind). One a
/// context led to is named with the file looked for: `redirected` is the
/// name asked for and where it led.
fn record_not_loaded(name: &[u8], redirected: Option<(&[u8], Search)>, status: u32) {
    let (what, detail) =
        if status == STATUS_DLL_NOT_FOUND { (4, 0) } else { (7, u64::from(status)) };
    let Some((asked, Search::Dir(dir))) = redirected else {
        GalaRecordMissing(name.as_ptr(), name.len(), what, detail);
        return;
    };
    let mut row = [0u8; 160]; // as much as the ledger keeps
    let mut n = 0;
    let dir = dir.iter().map(|&c| u8::try_from(c).ok().filter(u8::is_ascii).unwrap_or(b'?'));
    let text = asked.iter().chain(b"(a context says ").copied().chain(dir);
    for (slot, b) in row.iter_mut().zip(text.chain(name.iter().chain(b")").copied())) {
        *slot = b;
        n += 1;
    }
    GalaRecordMissing(row.as_ptr(), n, what, detail);
}

/// Loads the DLL `name` (normalized), or takes another reference on it:
/// maps it from where `search` finds it, binds its imports (loading those
/// DLLs first) and calls its DllMain with DLL_PROCESS_ATTACH once. `asked`
/// is the bare name a context led here from.
fn load_from(name: &[u8], search: Search, asked: Option<&[u8]>) -> Result<usize, u32> {
    let loaded = match search {
        Search::Dir(dir) => find_module_at(dir, name),
        Search::Default => find_module(name),
        // Which file it is is known once it is found (below).
        Search::Under(_) => None,
    };
    if let Some(slot) = loaded {
        return Ok(take(slot));
    }
    let base = match map_dll(name, search) {
        Ok(base) => base,
        Err(status) => {
            record_not_loaded(name, asked.map(|a| (a, search)), status);
            return Err(status);
        }
    };
    // Loaded already, by another path or another name: a module is its file.
    let file = last_file();
    if let Some(slot) = find_module_of(&file, Some(name)) {
        NtUnmapViewOfSection(-1, base);
        return Ok(take(slot));
    }
    // The executable's static imports (loaded at startup) stay for the
    // process's lifetime, as on Windows: FreeLibrary does not unload them.
    let refs = if STARTUP.load(core::sync::atomic::Ordering::Relaxed) { PINNED } else { 1 };
    let slot = match add_module(name, base, refs) {
        Ok(slot) => slot,
        Err(status) => {
            NtUnmapViewOfSection(-1, base);
            return Err(status);
        }
    };
    // SAFETY: under the loader lock; map_dll's last open_dll succeeded.
    let (path, n) = unsafe { ((*LAST_PATH.0.get()).path, (*LAST_PATH.0.get()).len) };
    set_module_path(slot, &path[..n], file);
    with_modules(|m| m[slot].redirected = asked.is_some());
    let initialize = || {
        bind_imports(base, Some(slot))?;
        // Its TLS, then its TLS callbacks and DllMain (DLL_PROCESS_ATTACH).
        if tls::register(base)? {
            tls::callbacks(base, tls::DLL_PROCESS_ATTACH);
        }
        with_modules(|m| m[slot].attached = true);
        ldr_initialized(slot);
        // lpvReserved: non-NULL for a DLL loaded with the program (the
        // initial context, as Windows passes), NULL for LoadLibrary.
        let reserved = if STARTUP.load(core::sync::atomic::Ordering::Relaxed) {
            INITIAL_CONTEXT.load(core::sync::atomic::Ordering::Relaxed)
        } else {
            0
        };
        match entry_point(base) {
            Some(entry) if entry(base, 1, reserved) == 0 => Err(STATUS_DLL_INIT_FAILED),
            _ => Ok(()),
        }
    };
    let attach = || {
        if is_foreign(base) {
            return Ok(()); // an IL-only assembly: mapped, nothing to run
        }
        // Its imports and its DllMain are in its own context, if its
        // manifest makes one.
        let cookie = contexts::enter(base)?;
        let initialized = initialize();
        contexts::leave(cookie);
        initialized
    };
    if let Err(status) = attach() {
        // Found and still not loaded: an import of its own that did not
        // bind, a TLS callback, or a DllMain that said no. Without this
        // the process dies STATUS_DLL_INIT_FAILED and nothing says which
        // DLL (ROADMAP OF).
        GalaRecordMissing(name.as_ptr(), name.len(), 7, u64::from(status));
        unload_module(slot);
        return Err(status);
    }
    Ok(slot)
}

/// Drops a reference on the module in `slot`; the last one detaches it
/// (DLL_PROCESS_DETACH), unmaps it and releases its dependencies.
fn unload_module(slot: usize) {
    let module = with_modules(|m| {
        if m[slot].refs == PINNED {
            return None;
        }
        m[slot].refs -= 1;
        if m[slot].refs != 0 {
            return None;
        }
        Some(m[slot])
    });
    let Some(module) = module else { return };
    // Recorded while its slot still has its path and its image is mapped.
    record_unload(slot);
    // DLL_PROCESS_DETACH to its DllMain, then its TLS callbacks (the
    // reverse of the attach), while it is still listed, as on Windows:
    // GetModuleHandle and GetModuleFileName of itself work in there.
    if module.attached {
        if let Some(entry) = entry_point(module.base) {
            entry(module.base, 0, 0);
        }
        tls::callbacks(module.base, tls::DLL_PROCESS_DETACH);
    }
    contexts::forget(module.base);
    with_modules(|m| m[slot] = FREE);
    ldr_unlink(slot);
    tls::unregister(module.base);
    NtUnmapViewOfSection(-1, module.base);
    for &dependency in module.dependencies[..module.dependency_count].iter().rev() {
        unload_module(dependency);
    }
}

/// Binds the imports of the image at `base` (the module in `slot`, or the
/// executable): loads each DLL and fills the IAT.
// TODO: TLS, delay-load imports, forwarders, bound imports.
fn bind_imports(base: usize, slot: Option<usize>) -> Result<(), u32> {
    let (rva, _) = directory(base, 1);
    if rva == 0 {
        return Ok(());
    }
    let mut desc = base + rva;
    // The status of the first missing import (STATUS_ORDINAL_NOT_FOUND
    // for one by ordinal, as Windows reports "the ordinal N could not be
    // located"), once every missing import is reported.
    let mut missing = None;
    // Whose imports these are, for the report of one that does not bind:
    // the executable is not in the module table, so its name comes from
    // its path.
    let mut who = [0u8; MAX_NAME];
    let who_len = match slot {
        Some(slot) => with_modules(|m| {
            let n = m[slot].name_len;
            who[..n].copy_from_slice(&m[slot].name[..n]);
            n
        }),
        None => normalize(image_path().iter().copied(), &mut who)?,
    };
    while rd32(desc + 12) != 0 {
        let mut name = [0u8; MAX_NAME];
        let len = normalize(
            c_str(base + rd32(desc + 12) as usize).iter().map(|&b| u16::from(b)),
            &mut name,
        )?;
        let dependency = load_module(&name[..len], Search::Default)?;
        if let Some(slot) = slot {
            let recorded = with_modules(|m| {
                let n = m[slot].dependency_count;
                let free = m[slot].dependencies.get_mut(n)?;
                *free = dependency;
                m[slot].dependency_count += 1;
                Some(())
            });
            if recorded.is_none() {
                let what = b"ntdll.dll!LdrLoadDll(too many dependencies)";
                GalaRecordMissing(what.as_ptr(), what.len(), 2, MAX_DEPENDENCIES as u64);
                unload_module(dependency);
                return Err(STATUS_NO_MEMORY);
            }
        }
        let dll = with_modules(|m| m[dependency].base);
        let lookup = base + rd32(if rd32(desc) != 0 { desc } else { desc + 16 }) as usize;
        let iat = base + rd32(desc + 16) as usize;
        let mut count = 0;
        while rdp(lookup + PTR * count) != 0 {
            count += 1;
        }
        let (mut at, mut size, mut old) = (iat, count * PTR, 0u32);
        if NtProtectVirtualMemory(-1, &mut at, &mut size, 0x04, &mut old) != STATUS_SUCCESS {
            return Err(STATUS_ENTRYPOINT_NOT_FOUND);
        }
        for i in 0..count {
            let entry = rdp(lookup + PTR * i);
            // IMAGE_ORDINAL_FLAG: the top bit.
            let (name, ordinal) = if entry >> (8 * PTR - 1) != 0 {
                (&[][..], (entry & 0xffff) as u32)
            } else {
                (c_str(base + (entry & 0x7fff_ffff) + 2), 0)
            };
            match export(dll, name, ordinal) {
                // SAFETY: the IAT slot, made writable above.
                Some(target) => unsafe { ((iat + PTR * i) as *mut usize).write_unaligned(target) },
                None => {
                    // As on Windows the image will not load, but every
                    // missing import is reported first (not just the first).
                    report_missing_export(
                        c_str(base + rd32(desc + 12) as usize),
                        name,
                        ordinal,
                        Some(&who[..who_len]),
                        MISSING_IMPORT,
                    );
                    missing.get_or_insert(if name.is_empty() {
                        STATUS_ORDINAL_NOT_FOUND
                    } else {
                        STATUS_ENTRYPOINT_NOT_FOUND
                    });
                }
            }
        }
        let (mut at, mut size, mut ignored) = (iat, count * PTR, 0u32);
        NtProtectVirtualMemory(-1, &mut at, &mut size, old, &mut ignored);
        // `imports=`: the kernel arms these slots so that the first call
        // through each is recorded, which is the only way to see a call
        // into a DLL gala did not write (nt::traceimports). After the
        // protection is back as it was, because the kernel writes the
        // slots itself, as a debugger's write does.
        if imports_traced(&name[..len], &who[..who_len]) {
            arm_imports(base, desc, iat, count, c_str(base + rd32(desc + 12) as usize));
        }
        desc += 20;
    }
    missing.map_or(Ok(()), Err)
}

/// Reports `dll!name` (or `dll!#ordinal`) to the kernel's missing-features
/// ledger (gala's own service; see `GalaRecordMissing`). With `importer`
/// it is an import that did not bind, which ends the load and is named
/// with the module whose import it is; without, a program's own lookup at
/// run time, which the program is told about and lives with.
/// The ledger kinds the loader reports under (`ledger::user_what`):
/// a name the DLL does not have and the program lives without, one the
/// loader could not bind (which ends the load), and one the DLL exports
/// and gala has not implemented, whose address is refused.
const MISSING_EXPORT: u32 = 1;
const MISSING_IMPORT: u32 = 8;
const STUB_REFUSED: u32 = 11;

/// Counts a gap in `dll`'s exports in the missing-features ledger under
/// `what`, as `dll!name` (or `dll!#ordinal`), naming the module whose
/// import it is when it is an import.
fn report_missing_export(
    dll: &[u8],
    name: &[u8],
    ordinal: u32,
    importer: Option<&[u8]>,
    what: u32,
) {
    let mut text = [0u8; 128];
    let mut n = import_name(dll, name, ordinal, &mut text);
    if let Some(importer) = importer {
        for part in [&b"(imported by "[..], importer, b")"] {
            for &b in part {
                if n < text.len() {
                    text[n] = b;
                    n += 1;
                }
            }
        }
    }
    GalaRecordMissing(text.as_ptr(), n, what, u64::from(ordinal));
}

/// `dll!name` (or `dll!#ordinal` for an import by ordinal) in `out`,
/// truncated to its length: how an import is named wherever gala names
/// one, so that a ledger entry and an import trace spell the same import
/// the same way. The length written.
fn import_name(dll: &[u8], name: &[u8], ordinal: u32, out: &mut [u8]) -> usize {
    let mut n = 0;
    let mut push = |bytes: &[u8]| {
        for &b in bytes {
            if n < out.len() {
                out[n] = b;
                n += 1;
            }
        }
    };
    push(dll);
    push(b"!");
    if name.is_empty() {
        push(b"#");
        let mut digits = [0u8; 10];
        let (mut v, mut d) = (ordinal, digits.len());
        loop {
            d -= 1;
            digits[d] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        push(&digits[d..]);
    } else {
        push(name);
    }
    n
}

/// `imports=`: whether the kernel arms this process's import slots and,
/// if so, the name of the DLL they must come from (length 0: every DLL).
/// Asked of the kernel once (`GalaImports` op 0), so that a process the
/// option does not name pays one system call for its whole life. Used
/// under the loader lock.
#[derive(Clone, Copy)]
struct Traced {
    asked: bool,
    wanted: bool,
    dll: [u8; MAX_NAME],
    dll_len: usize,
    image: [u8; MAX_NAME],
    image_len: usize,
}

/// From the kernel's answer to `GalaImports` op 0: the returns of calls
/// through the armed slots are trapped as well (`imports_answers=`), so
/// a walk of this thread's own frames has to ask for the pending ones
/// back first. Its own static and not a field of [`Traced`], which is
/// read under the loader lock, because [`walking`] is called from
/// exception dispatch on any thread; relaxed, the loader having written
/// it before any import of ours could have been called.
static ANSWERS_TRAPPED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Says that a walk of this thread's frames begins at the CONTEXT
/// `context`, so that the kernel puts the returns this thread's calls
/// through armed import slots are waiting for back where those calls
/// left them -- and gives back the return address of the call the walk
/// begins in, which is what that CONTEXT's pc is: the exception is
/// reported at the frame of the call that raised, by the address it
/// would have returned to. Answers the trap address it put the real one
/// in place of, so that a record naming the same address can be
/// repaired with it, and 0 where there was nothing to replace.
///
/// A trap address is in no image and in no function table, so a frame
/// still holding one is where the walk ends -- and a pc that is one
/// ends it on its first frame: the handlers are never asked and an
/// exception the program would have caught kills it instead. Nothing
/// but the program can say when a walk begins, an exception raised in
/// user mode (RtlRaiseException, and with it every C++ throw) being
/// dispatched without a single system call. Costs one relaxed load
/// where the option is not in use, which is every run but a traced one.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn walking(context: *mut u8) -> u64 {
    if !ANSWERS_TRAPPED.load(core::sync::atomic::Ordering::Relaxed) {
        return 0;
    }
    let pc = crate::seh::context_pc(context);
    let mut answer = 0u64;
    GalaImports(2, crate::seh::context_sp(context), pc, &mut answer as *mut u64 as u64);
    if answer == 0 {
        return 0;
    }
    crate::seh::set_context_pc(context, answer);
    pc
}

struct TracedImports(core::cell::UnsafeCell<Traced>);

// SAFETY: used under the loader lock.
unsafe impl Sync for TracedImports {}

static TRACED_IMPORTS: TracedImports = TracedImports(core::cell::UnsafeCell::new(Traced {
    asked: false,
    wanted: false,
    dll: [0; MAX_NAME],
    dll_len: 0,
    image: [0; MAX_NAME],
    image_len: 0,
}));

/// Whether the imports this image takes from `dll` are to be armed
/// (`imports=`; see `arm_imports`). `dll` is a normalized name, compared
/// with the option's as a file name is: without regard to case; and so
/// is `who`, the image taking them, against `imports_in=`'s name, which
/// is the image a record's `from` names.
fn imports_traced(dll: &[u8], who: &[u8]) -> bool {
    // SAFETY: the loader lock is held (see `TracedImports`).
    let state = unsafe { &mut *TRACED_IMPORTS.0.get() };
    if !state.asked {
        state.asked = true;
        // Two words out, whatever this build's pointer is wide: the
        // name's length and the flags.
        let mut answer = [0u64; 2];
        let status = GalaImports(
            0,
            state.dll.as_mut_ptr() as u64,
            state.dll.len() as u64,
            answer.as_mut_ptr() as u64,
        );
        state.wanted = status == STATUS_SUCCESS;
        state.dll_len = if state.wanted { (answer[0] as usize).min(state.dll.len()) } else { 0 };
        if state.wanted && answer[1] & 1 != 0 {
            ANSWERS_TRAPPED.store(true, core::sync::atomic::Ordering::Relaxed);
        }
        // The image `imports_in=` named, in its own op and its own
        // buffer (`GalaImports` op 3).
        if state.wanted {
            let mut written = 0u64;
            let got = GalaImports(
                3,
                state.image.as_mut_ptr() as u64,
                state.image.len() as u64,
                &mut written as *mut u64 as u64,
            );
            state.image_len =
                if got == STATUS_SUCCESS { (written as usize).min(state.image.len()) } else { 0 };
        }
    }
    state.wanted
        && (state.dll_len == 0 || state.dll[..state.dll_len].eq_ignore_ascii_case(dll))
        && (state.image_len == 0 || state.image[..state.image_len].eq_ignore_ascii_case(who))
}

/// One import reported to the kernel (`GalaImports` op 1): the address of
/// its IAT slot, the export's address the slot holds, and the import's
/// name and its length. Four words whatever the build's pointer size, so
/// that the kernel reads one shape of entry.
#[repr(C)]
#[derive(Clone, Copy)]
struct ImportEntry {
    slot: u64,
    target: u64,
    name: u64,
    name_len: u64,
}

impl ImportEntry {
    const NONE: Self = Self { slot: 0, target: 0, name: 0, name_len: 0 };
}

/// Asks the kernel to arm the imports this image takes from one DLL: it
/// writes each slot with an address in a region reserved here and never
/// committed, so that the first call through the slot faults and is
/// recorded (`imports=`, nt::traceimports). The slot holds the export's
/// address again afterwards, so only the first call through it costs
/// anything.
///
/// Imports of functions only. An import of a variable is left as it is:
/// the value the program reads from such a slot *is* the trap address,
/// and nothing faults on a read of it, so the program would get the
/// address of a reserved page in place of its variable. An import whose
/// target is not in an executable section is one of those.
///
/// Nothing at all is armed for a descriptor with no lookup table of its
/// own (no OriginalFirstThunk): there the IAT *was* the lookup table, so
/// the binding just done overwrote the names, and a slot whose import
/// cannot be named is worth less than the ledger row that says so.
fn arm_imports(base: usize, desc: usize, iat: usize, count: usize, dll: &[u8]) {
    /// One trap address per armed slot, 16 bytes apart: the kernel's
    /// `traceimports::STRIDE`, which is what makes a trap address name
    /// the slot it came from.
    const STRIDE: usize = 16;
    /// Imports reported per system call. Small enough that the entries
    /// and their names are a stack array in a loader that recurses,
    /// large enough that a DLL's imports take a few calls and not one
    /// each.
    const CHUNK: usize = 16;
    /// Room for `dll!name`, as much of it as the kernel keeps.
    const NAME_LEN: usize = 96;
    // A descriptor with no imports left to bind: there is nothing to
    // reserve for, and a reservation of nothing would be refused and
    // read as a gap.
    if count == 0 {
        return;
    }
    if rd32(desc) == 0 {
        let what = b"ntdll.dll!LdrpBindImports(imports= needs OriginalFirstThunk)";
        GalaRecordMissing(what.as_ptr(), what.len(), 2, count as u64);
        return;
    }
    let lookup = base + rd32(desc) as usize;
    let (mut region, mut size) = (0usize, count * STRIDE);
    // MEM_RESERVE | PAGE_NOACCESS: reserved and never committed, which
    // is what turns the first call through an armed slot into the fault
    // the kernel answers.
    if NtAllocateVirtualMemory(-1, &mut region, 0, &mut size, 0x2000, 0x01) != STATUS_SUCCESS {
        let what = b"ntdll.dll!LdrpBindImports(no region for import traps)";
        GalaRecordMissing(what.as_ptr(), what.len(), 2, count as u64);
        return;
    }
    let mut entries = [ImportEntry::NONE; CHUNK];
    let mut names = [[0u8; NAME_LEN]; CHUNK];
    let (mut held, mut reported) = (0, 0);
    for i in 0..count {
        let target = rdp(iat + PTR * i);
        // Not bound (the load is failing), or not a function.
        if target == 0 || !image_of(target).is_some_and(|image| in_code(image, target)) {
            continue;
        }
        let entry = rdp(lookup + PTR * i);
        // IMAGE_ORDINAL_FLAG: the top bit, as in `bind_imports`.
        let (name, ordinal) = if entry >> (8 * PTR - 1) != 0 {
            (&[][..], (entry & 0xffff) as u32)
        } else {
            (c_str(base + (entry & 0x7fff_ffff) + 2), 0)
        };
        let len = import_name(dll, name, ordinal, &mut names[held]);
        entries[held] = ImportEntry {
            slot: (iat + PTR * i) as u64,
            target: target as u64,
            name: names[held].as_ptr() as u64,
            name_len: len as u64,
        };
        held += 1;
        if held == CHUNK {
            report_imports(&entries[..held], region, size, reported);
            reported += held;
            held = 0;
        }
    }
    if held != 0 {
        report_imports(&entries[..held], region, size, reported);
        reported += held;
    }
    if reported == 0 {
        // Nothing to trap (every import here is of a variable, or none
        // bound): the address space goes back rather than staying
        // reserved for the life of the process.
        let (mut at, mut len) = (region, 0usize);
        NtFreeVirtualMemory(-1, &mut at, &mut len, 0x8000); // MEM_RELEASE
    }
}

/// Reports one chunk of imports (`GalaImports` op 1). Their trap
/// addresses are the `entries.len()` starting at `first` in the region at
/// `region` (`size` bytes), so that the chunks of one image's imports
/// from one DLL share a region.
fn report_imports(entries: &[ImportEntry], region: usize, size: usize, first: usize) {
    let block = [region as u64, size as u64, first as u64];
    GalaImports(1, entries.as_ptr() as u64, entries.len() as u64, block.as_ptr() as u64);
}

/// The normalized name in a UNICODE_STRING.
fn unicode_name(name: *const UnicodeString, out: &mut [u8; MAX_NAME]) -> Result<usize, u32> {
    if name.is_null() {
        return Err(STATUS_DLL_NOT_FOUND);
    }
    // SAFETY: the caller passes a valid UNICODE_STRING.
    let chars = unsafe {
        let name = &*name;
        core::slice::from_raw_parts(name.buffer, usize::from(name.length) / 2)
    };
    normalize(chars.iter().copied(), out)
}

/// LdrLoadDll(DllPath, DllCharacteristics, DllName, DllHandle): loads a DLL
/// (a path's from its directory; a name from the executable's, then
/// System32), its dependencies first from the DLL's own directory with
/// LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR.
///
/// # Safety
/// `name` must be a valid UNICODE_STRING and `handle` writable.
unsafe extern "system" fn ldr_load_dll(
    path: *const u16,
    _characteristics: *const u32,
    name: *const UnicodeString,
    handle: *mut usize,
) -> u32 {
    // As on newer Windows, LoadLibraryExW's LOAD_LIBRARY_SEARCH_* flags come
    // in `path` with its low bit set (a real path is 2-byte aligned).
    let flags = if path as usize & 1 != 0 { path as usize & !1 } else { 0 };
    // A name with an absolute directory loads from that directory only;
    // one with a relative directory is searched for under it.
    let (dir, absolute) = match explicit_dir(name) {
        Some((d, absolute)) => (Some(d), absolute),
        None => (None, false),
    };
    let search = match dir {
        Some(d) if absolute => Search::Dir(d),
        Some(d) => Search::Under(d),
        None => Search::Default,
    };
    let dir = dir.filter(|_| absolute);
    // SAFETY: under the loader lock (LdrLoadDll holds it); the outer
    // load's directory and flags are kept for a DllMain that loads
    // another DLL.
    let (saved, saved_flags) = unsafe { (*LOAD_DIR.0.get(), *LOAD_FLAGS.0.get()) };
    // SAFETY: as above.
    unsafe { *LOAD_FLAGS.0.get() = flags };
    if let Some(d) = dir.filter(|d| flags & SEARCH_DLL_LOAD_DIR != 0 && d.len() <= MAX_PATH) {
        // SAFETY: as above.
        unsafe {
            (*LOAD_DIR.0.get()).set(d);
        }
    }
    let mut buf = [0u8; MAX_NAME];
    let loaded = unicode_name(name, &mut buf).and_then(|n| load_module(&buf[..n], search));
    // SAFETY: as above.
    unsafe {
        *LOAD_DIR.0.get() = saved;
        *LOAD_FLAGS.0.get() = saved_flags;
    }
    match loaded {
        Ok(slot) => {
            // SAFETY: the caller passes a writable handle.
            unsafe { handle.write(with_modules(|m| m[slot].base)) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// The directory of a DLL path, up to and including its last separator,
/// and whether it is absolute (`C:\dir\x.dll` or `\\server\...`) or
/// relative (`plugins\x.dll`, `..\lib\x.dll`); None for a bare name, and
/// for one relative to a drive (`\x\y.dll`, `C:x\y.dll`), which gala does
/// not resolve (its file name is searched for, and the ledger says so).
fn explicit_dir(name: *const UnicodeString) -> Option<(&'static [u16], bool)> {
    if name.is_null() {
        return None;
    }
    // SAFETY: the caller's UNICODE_STRING.
    let units = unsafe {
        let n = &*name;
        if n.buffer.is_null() {
            return None;
        }
        core::slice::from_raw_parts(n.buffer, usize::from(n.length) / 2)
    };
    let slash = |c: u16| c == u16::from(b'\\') || c == u16::from(b'/');
    let absolute = (units.len() > 2 && units[1] == u16::from(b':') && slash(units[2]))
        || (units.len() > 1 && slash(units[0]) && slash(units[1]));
    // Relative to the current drive's root (`\dir\x.dll`) or to a
    // drive's current directory (`C:dir\x.dll`): not resolved, the file
    // name searched for as before.
    if !absolute && (units.first().is_some_and(|&c| slash(c)) || units.get(1) == Some(&0x3a)) {
        let what = b"ntdll.dll!LdrLoadDll(path relative to a drive)";
        GalaRecordMissing(what.as_ptr(), what.len(), 2, units.len() as u64);
        return None;
    }
    let end = units.iter().rposition(|&c| slash(c))?;
    Some((&units[..=end], absolute))
}

/// The loaded module the name of a LdrGetDllHandle means, `name` being
/// its normalized file name and `dir` its directory, if it has one
/// (`explicit_dir`).
fn loaded_module(name: &[u8], dir: Option<(&[u16], bool)>) -> Result<usize, u32> {
    let mut units = [0u16; MAX_COMPONENT + 4];
    let found = match dir {
        // A bare name: what the active contexts say it is, else the module
        // that has it.
        None => {
            let mut path = [0u16; MAX_PATH];
            let n = contexts::redirect(name, &mut path)?;
            if n != 0 {
                let mut file = [0u8; MAX_NAME];
                let (dir, n) = split_path(&path[..n], &mut file)?;
                find_module_at(dir, &file[..n])
            } else {
                find_module(name)
            }
        }
        // A path: the module of the file it leads to.
        Some((dir, true)) => find_module_at(dir, name).or_else(|| {
            let n = name_units(name, &mut units);
            find_module_of(&file_at(dir, &[], &units[..n]), None)
        }),
        // One relative to the directories a DLL is searched in: the first
        // that has the file decides, loaded or not.
        Some((sub, false)) => {
            let n = name_units(name, &mut units);
            search_directories(0, |dir| match file_at(dir, sub, &units[..n]) {
                NO_FILE => None,
                id => Some(find_module_of(&id, None)),
            })
            .flatten()
        }
    };
    found.ok_or(STATUS_DLL_NOT_FOUND)
}

/// LdrGetDllHandle(DllPath, DllCharacteristics, DllName, DllHandle): the
/// base of a loaded module.
///
/// # Safety
/// As for `LdrLoadDll`.
unsafe extern "system" fn ldr_get_dll_handle(
    _path: *const u16,
    _characteristics: *const u32,
    name: *const UnicodeString,
    handle: *mut usize,
) -> u32 {
    let mut buf = [0u8; MAX_NAME];
    let found =
        unicode_name(name, &mut buf).and_then(|n| loaded_module(&buf[..n], explicit_dir(name)));
    match found {
        Ok(slot) => {
            // SAFETY: the caller passes a writable handle.
            unsafe { handle.write(with_modules(|m| m[slot].base)) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

#[repr(C)]
pub struct AnsiString {
    length: u16,
    maximum_length: u16,
    buffer: *const u8,
}

/// LdrGetProcedureAddress(DllHandle, ProcedureName, ProcedureNumber,
/// ProcedureAddress): an export by name, or by ordinal if the name is null.
///
/// # Safety
/// `module` must be a loaded image, `name` null or a valid ANSI_STRING,
/// `address` writable.
unsafe extern "system" fn ldr_get_procedure_address(
    module: usize,
    name: *const AnsiString,
    ordinal: u32,
    address: *mut usize,
) -> u32 {
    // A null module means the executable (as on Windows, where
    // GetProcAddress(NULL, ...) searches it).
    let module = if module == 0 { image_base() } else { module };
    let found = if name.is_null() {
        export(module, &[], ordinal).ok_or(STATUS_ORDINAL_NOT_FOUND)
    } else {
        // SAFETY: the caller passes a valid ANSI_STRING.
        let name = unsafe {
            let name = &*name;
            core::slice::from_raw_parts(name.buffer, usize::from(name.length))
        };
        match name {
            [] => Err(STATUS_PROCEDURE_NOT_FOUND),
            // A missing name is STATUS_ENTRYPOINT_NOT_FOUND (Windows 11
            // 25H2); both are ERROR_PROC_NOT_FOUND to GetProcAddress.
            _ => export(module, name, 0).ok_or(STATUS_ENTRYPOINT_NOT_FOUND),
        }
    };
    // An export whose body is a `.gstub` stub is refused like an absent
    // one, so that a program probing for an optional function takes its
    // fallback (`gala_stubs`). It is not the same gap, though, and the
    // ledger must not spell it the same: the name is in the export table
    // and only its body is unwritten, which is the difference between
    // implementing a function and adding an export. A program that binds
    // such a name by delay load does not probe at all -- it ends on
    // 0xc06d007f -- and then the row is the whole explanation.
    let mut stub = false;
    let found = found.and_then(|target| {
        let missing =
            if name.is_null() { STATUS_ORDINAL_NOT_FOUND } else { STATUS_ENTRYPOINT_NOT_FOUND };
        if is_unimplemented_stub(target) {
            stub = true;
            Err(missing)
        } else {
            Ok(target)
        }
    });
    // Programs probe for optional functions this way: every miss goes to
    // the missing-features ledger (`dll!name`), under the kind that says
    // which miss it was.
    if found.is_err() {
        let mut dll = [0u8; MAX_NAME];
        let len = with_modules(|m| {
            m.iter().find(|e| e.base != 0 && e.base == module).map_or(0, |e| {
                dll[..e.name_len].copy_from_slice(&e.name[..e.name_len]);
                e.name_len
            })
        });
        let wanted = if name.is_null() {
            &[][..]
        } else {
            // SAFETY: the caller passes a valid ANSI_STRING.
            unsafe { core::slice::from_raw_parts((*name).buffer, usize::from((*name).length)) }
        };
        report_missing_export(
            &dll[..len],
            wanted,
            ordinal,
            None,
            if stub { STUB_REFUSED } else { MISSING_EXPORT },
        );
    }
    match found {
        Ok(target) => {
            // SAFETY: the caller passes a writable address.
            unsafe { address.write(target) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// LdrUnloadDll(DllHandle): drops a reference taken by LdrLoadDll.
extern "system" fn ldr_unload_dll(module: usize) -> u32 {
    match with_modules(|m| m.iter().position(|m| m.base != 0 && m.base == module)) {
        Some(slot) => {
            unload_module(slot);
            STATUS_SUCCESS
        }
        None => STATUS_DLL_NOT_FOUND,
    }
}

/// Records the executable and ntdll as pinned modules (in that order, the
/// order of PEB.Ldr's load order list on Windows).
fn register_startup_modules(ntdll: usize, image: usize) -> Result<(), u32> {
    ldr_init();
    let image_path = image_path();
    let mut name = [0u8; MAX_NAME];
    // An executable whose name is not a plain ASCII one is just not listed.
    if let Ok(n) = normalize(image_path.iter().copied(), &mut name) {
        let slot = add_module(&name[..n], image, PINNED)?;
        set_module_path(slot, image_path, NO_FILE);
    }
    let ntdll_slot = add_module(b"ntdll.dll", ntdll, PINNED)?;
    // ntdll's file: <NtSystemRoot>\System32\ntdll.dll.
    let mut path = [0u16; MAX_DIRECTORY];
    let mut n = windows_directory(&mut path, SYSTEM_DIR);
    for &b in b"ntdll.dll" {
        path[n] = u16::from(b);
        n += 1;
    }
    set_module_path(ntdll_slot, &path[..n], NO_FILE);
    // ntdll is initialized first; the executable is never in that list.
    ldr_initialized(ntdll_slot);
    ldr().0.initialized = 1;
    Ok(())
}

/// NTSTATUS -> Win32 error code, for the statuses gala returns (written from
/// the documented correspondences: Microsoft's NTSTATUS/Win32 error
/// reference, Wine's mapping table as a cross-check).
const STATUS_TO_ERROR: &[(u32, u32)] = &[
    (0x0000_0000, 0),    // SUCCESS
    (0x0000_0080, 735),  // ABANDONED_WAIT_0 -> ERROR_ABANDONED_WAIT_0
    (0x0000_0102, 1460), // TIMEOUT -> ERROR_TIMEOUT
    (0x0000_0103, 997),  // PENDING -> ERROR_IO_PENDING
    (0x4000_0000, 183),  // OBJECT_NAME_EXISTS -> ERROR_ALREADY_EXISTS
    (0x8000_0005, 234),  // BUFFER_OVERFLOW -> ERROR_MORE_DATA
    (0x8000_0006, 18),   // NO_MORE_FILES
    (0xc000_0001, 31),   // UNSUCCESSFUL -> ERROR_GEN_FAILURE
    (0xc000_01ac, 1656), // NOT_SAME_OBJECT -> ERROR_NOT_SAME_OBJECT
    (0xc000_0002, 1),    // NOT_IMPLEMENTED -> ERROR_INVALID_FUNCTION
    (0xc000_0003, 87),   // INVALID_INFO_CLASS -> ERROR_INVALID_PARAMETER
    (0xc000_0004, 24),   // INFO_LENGTH_MISMATCH -> ERROR_BAD_LENGTH
    (0xc000_0005, 998),  // ACCESS_VIOLATION -> ERROR_NOACCESS
    (0xc000_0008, 6),    // INVALID_HANDLE
    (0xc000_000b, 87),   // INVALID_CID -> ERROR_INVALID_PARAMETER
    (0xc000_000d, 87),   // INVALID_PARAMETER
    (0xc000_0054, 33),   // FILE_LOCK_CONFLICT -> ERROR_LOCK_VIOLATION
    (0xc000_0055, 33),   // LOCK_NOT_GRANTED -> ERROR_LOCK_VIOLATION
    (0xc000_00be, 53),   // BAD_NETWORK_PATH -> ERROR_BAD_NETPATH
    (0xc000_00cc, 67),   // BAD_NETWORK_NAME -> ERROR_BAD_NET_NAME
    (0xc000_007e, 158),  // RANGE_NOT_LOCKED -> ERROR_NOT_LOCKED
    (0xc000_007f, 112),  // DISK_FULL -> ERROR_DISK_FULL
    (0xc000_0185, 1117), // IO_DEVICE_ERROR -> ERROR_IO_DEVICE
    (0xc000_0184, 22),   // INVALID_DEVICE_STATE -> ERROR_BAD_COMMAND
    (0xc000_0030, 87),   // INVALID_PARAMETER_MIX -> ERROR_INVALID_PARAMETER
    (0xc000_000f, 2),    // NO_SUCH_FILE -> ERROR_FILE_NOT_FOUND
    (0xc000_0010, 1),    // INVALID_DEVICE_REQUEST -> ERROR_INVALID_FUNCTION
    (0xc000_0011, 38),   // END_OF_FILE -> ERROR_HANDLE_EOF
    (0xc000_0017, 8),    // NO_MEMORY -> ERROR_NOT_ENOUGH_MEMORY
    (0xc000_012d, 1455), // COMMITMENT_LIMIT -> ERROR_COMMITMENT_LIMIT
    (0xc000_0129, 565),  // TOO_MANY_THREADS -> ERROR_TOO_MANY_THREADS
    (0xc000_0018, 487),  // CONFLICTING_ADDRESSES -> ERROR_INVALID_ADDRESS
    (0xc000_001c, 1),    // INVALID_SYSTEM_SERVICE -> ERROR_INVALID_FUNCTION
    (0xc000_0022, 5),    // ACCESS_DENIED
    (0xc000_0023, 122),  // BUFFER_TOO_SMALL -> ERROR_INSUFFICIENT_BUFFER
    (0xc000_0024, 6),    // OBJECT_TYPE_MISMATCH -> ERROR_INVALID_HANDLE
    (0xc000_0033, 123),  // OBJECT_NAME_INVALID -> ERROR_INVALID_NAME
    (0xc000_0034, 2),    // OBJECT_NAME_NOT_FOUND -> ERROR_FILE_NOT_FOUND
    (0xc000_014b, 109),  // PIPE_BROKEN -> ERROR_BROKEN_PIPE
    (0xc000_00b1, 232),  // PIPE_CLOSING -> ERROR_NO_DATA
    (0xc000_00ab, 231),  // INSTANCE_NOT_AVAILABLE -> ERROR_PIPE_BUSY
    (0xc000_00ac, 231),  // PIPE_NOT_AVAILABLE -> ERROR_PIPE_BUSY
    (0xc000_00ad, 230),  // INVALID_PIPE_STATE -> ERROR_BAD_PIPE
    (0xc000_00ae, 231),  // PIPE_BUSY -> ERROR_PIPE_BUSY
    (0xc000_00af, 1),    // ILLEGAL_FUNCTION -> ERROR_INVALID_FUNCTION
    (0xc000_00b0, 233),  // PIPE_DISCONNECTED -> ERROR_PIPE_NOT_CONNECTED
    (0xc000_00b2, 535),  // PIPE_CONNECTED -> ERROR_PIPE_CONNECTED
    (0xc000_00b3, 536),  // PIPE_LISTENING -> ERROR_PIPE_LISTENING
    (0xc000_00b4, 230),  // INVALID_READ_MODE -> ERROR_BAD_PIPE
    (0xc000_00b5, 121),  // IO_TIMEOUT -> ERROR_SEM_TIMEOUT
    (0xc000_00d9, 232),  // PIPE_EMPTY -> ERROR_NO_DATA
    (0xc000_010d, 1368), // CANNOT_IMPERSONATE -> ERROR_CANNOT_IMPERSONATE
    (0x0000_0106, 1300), // NOT_ALL_ASSIGNED -> ERROR_NOT_ALL_ASSIGNED
    (0xc000_005c, 1309), // NO_IMPERSONATION_TOKEN -> ERROR_NO_IMPERSONATION_TOKEN
    (0xc000_005f, 1312), // NO_SUCH_LOGON_SESSION -> ERROR_NO_SUCH_LOGON_SESSION
    (0xc000_0060, 1313), // NO_SUCH_PRIVILEGE -> ERROR_NO_SUCH_PRIVILEGE
    (0xc000_0061, 1314), // PRIVILEGE_NOT_HELD -> ERROR_PRIVILEGE_NOT_HELD
    (0xc000_0446, 1299), // INVALID_LABEL -> ERROR_INVALID_LABEL
    (0xc000_049d, 367),  // CHILD_PROCESS_BLOCKED -> ERROR_CHILD_PROCESS_BLOCKED
    (0xc000_0604, 1655), // DYNAMIC_CODE_BLOCKED -> ERROR_DYNAMIC_CODE_BLOCKED
    (0xc000_0100, 203),  // VARIABLE_NOT_FOUND -> ERROR_ENVVAR_NOT_FOUND
    (0xc000_00a2, 19),   // MEDIA_WRITE_PROTECTED -> ERROR_WRITE_PROTECT
    (0xc000_0078, 1337), // INVALID_SID -> ERROR_INVALID_SID
    (0xc000_007c, 1008), // NO_TOKEN -> ERROR_NO_TOKEN
    (0xc000_00a5, 1346), // BAD_IMPERSONATION_LEVEL -> ERROR_BAD_IMPERSONATION_LEVEL
    (0xc000_00a8, 1349), // BAD_TOKEN_TYPE -> ERROR_BAD_TOKEN_TYPE
    (0xc000_a202, 4253), // INVALID_PACKAGE_SID_LENGTH -> ERROR_INVALID_PACKAGE_SID_LENGTH
    (0xc000_0058, 1305), // UNKNOWN_REVISION -> ERROR_UNKNOWN_REVISION
    (0xc000_005a, 1307), // INVALID_OWNER -> ERROR_INVALID_OWNER
    (0xc000_005b, 1308), // INVALID_PRIMARY_GROUP -> ERROR_INVALID_PRIMARY_GROUP
    (0xc000_0077, 1336), // INVALID_ACL -> ERROR_INVALID_ACL
    (0xc000_0079, 1338), // INVALID_SECURITY_DESCR -> ERROR_INVALID_SECURITY_DESCR
    (0xc000_00e6, 1360), // GENERIC_NOT_MAPPED -> ERROR_GENERIC_NOT_MAPPED
    (0xc000_00e7, 1361), // BAD_DESCRIPTOR_FORMAT -> ERROR_BAD_DESCRIPTOR_FORMAT
    (0xc000_006d, 1326), // LOGON_FAILURE -> ERROR_LOGON_FAILURE
    (0xc000_015b, 1385), // LOGON_TYPE_NOT_GRANTED -> ERROR_LOGON_TYPE_NOT_GRANTED
    (0xc000_00fe, 1364), // NO_SUCH_PACKAGE -> ERROR_NO_SUCH_PACKAGE
    (0xc000_0035, 183),  // OBJECT_NAME_COLLISION -> ERROR_ALREADY_EXISTS
    (0xc000_0039, 161),  // OBJECT_PATH_INVALID -> ERROR_BAD_PATHNAME
    (0xc000_003a, 3),    // OBJECT_PATH_NOT_FOUND -> ERROR_PATH_NOT_FOUND
    (0xc000_003b, 161),  // OBJECT_PATH_SYNTAX_BAD -> ERROR_BAD_PATHNAME
    (0x8000_0011, 170),  // DEVICE_BUSY -> ERROR_BUSY
    (0xc000_0235, 6),    // HANDLE_NOT_CLOSABLE -> ERROR_INVALID_HANDLE
    (0xc000_0041, 5),    // PORT_CONNECTION_REFUSED -> ERROR_ACCESS_DENIED
    (0xc000_0043, 32),   // SHARING_VIOLATION
    (0xc000_0045, 87),   // INVALID_PAGE_PROTECTION -> ERROR_INVALID_PARAMETER
    (0xc000_004e, 87),   // SECTION_PROTECTION -> ERROR_INVALID_PARAMETER
    (0xc000_0046, 288),  // MUTANT_NOT_OWNED -> ERROR_NOT_OWNER
    (0xc000_0047, 298),  // SEMAPHORE_LIMIT_EXCEEDED -> ERROR_TOO_MANY_POSTS
    (0xc000_004b, 5),    // THREAD_IS_TERMINATING -> ERROR_ACCESS_DENIED
    (0xc000_010a, 5),    // PROCESS_IS_TERMINATING -> ERROR_ACCESS_DENIED
    (0x8000_000d, 299),  // PARTIAL_COPY -> ERROR_PARTIAL_COPY
    (0xc000_007a, 127),  // PROCEDURE_NOT_FOUND -> ERROR_PROC_NOT_FOUND
    (0xc000_007b, 193),  // INVALID_IMAGE_FORMAT -> ERROR_BAD_EXE_FORMAT
    (0xc000_00a0, 487),  // MEMORY_NOT_ALLOCATED -> ERROR_INVALID_ADDRESS
    (0xc000_00ba, 5),    // FILE_IS_A_DIRECTORY -> ERROR_ACCESS_DENIED
    (0xc000_00bb, 50),   // NOT_SUPPORTED
    (0xc000_0056, 5),    // DELETE_PENDING -> ERROR_ACCESS_DENIED
    (0xc000_0101, 145),  // DIRECTORY_NOT_EMPTY -> ERROR_DIR_NOT_EMPTY
    (0xc000_0103, 267),  // NOT_A_DIRECTORY -> ERROR_DIRECTORY
    (0xc000_0121, 5),    // CANNOT_DELETE -> ERROR_ACCESS_DENIED
    (0x8000_001a, 259),  // NO_MORE_ENTRIES -> ERROR_NO_MORE_ITEMS
    (0xc000_017c, 1018), // KEY_DELETED -> ERROR_KEY_DELETED
    (0xc000_0044, 1816), // QUOTA_EXCEEDED -> ERROR_NOT_ENOUGH_QUOTA
    (0xc000_009a, 1450), // INSUFFICIENT_RESOURCES -> ERROR_NO_SYSTEM_RESOURCES
    (0xc000_0181, 1021), // CHILD_MUST_BE_VOLATILE -> ERROR_CHILD_MUST_BE_VOLATILE
    (0xc000_0120, 995),  // CANCELLED -> ERROR_OPERATION_ABORTED
    (0xc000_0135, 126),  // DLL_NOT_FOUND -> ERROR_MOD_NOT_FOUND
    // SXS_CANT_GEN_ACTCTX -> ERROR_SXS_CANT_GEN_ACTCTX
    (0xc015_0002, 14001),
    (0xc000_012f, 193),  // INVALID_IMAGE_NOT_MZ -> ERROR_BAD_EXE_FORMAT
    (0xc000_0138, 182),  // ORDINAL_NOT_FOUND -> ERROR_INVALID_ORDINAL
    (0xc000_0139, 127),  // ENTRYPOINT_NOT_FOUND -> ERROR_PROC_NOT_FOUND
    (0xc000_0225, 1168), // NOT_FOUND -> ERROR_NOT_FOUND
    (0xc000_0275, 4390), // NOT_A_REPARSE_POINT -> ERROR_NOT_A_REPARSE_POINT
    (0xc000_0276, 4393), // IO_REPARSE_TAG_INVALID -> ERROR_REPARSE_TAG_INVALID
    (0xc000_0277, 4394), // IO_REPARSE_TAG_MISMATCH -> ERROR_REPARSE_TAG_MISMATCH
    (0xc000_0278, 4392), // IO_REPARSE_DATA_INVALID -> ERROR_INVALID_REPARSE_DATA
    (0xc000_0279, 1920), // IO_REPARSE_TAG_NOT_HANDLED -> ERROR_CANT_ACCESS_FILE
    (0xc000_0280, 1921), // REPARSE_POINT_NOT_RESOLVED -> ERROR_CANT_RESOLVE_FILENAME
    (0xc000_00e8, 1784), // INVALID_USER_BUFFER -> ERROR_INVALID_USER_BUFFER
    (0xc000_0206, 1784), // INVALID_BUFFER_SIZE -> ERROR_INVALID_USER_BUFFER
];

/// NtFlushBuffersFileEx(FileHandle, Flags, Parameters, ParametersSize,
/// *IoStatusBlock): NtFlushBuffersFile (gala's volume is in memory, so the
/// FLUSH_FLAGS_FILE_DATA_ONLY / NO_SYNC / FILE_DATA_SYNC_ONLY variants are
/// all the same). Flags beyond those are not refused: Windows 11 25H2
/// flushed with 0x100 on NTFS (kernel32_file_test); which, if any, it
/// refuses is not measured, so they are recorded in the ledger and
/// ignored. Parameters are STATUS_INVALID_PARAMETER (none is documented).
#[unsafe(no_mangle)]
pub extern "system" fn NtFlushBuffersFileEx(
    h: usize,
    flags: u32,
    parameters: *const u8,
    size: u32,
    iosb: *mut [usize; 2],
) -> u32 {
    if !parameters.is_null() || size != 0 {
        return 0xc000_000d;
    }
    if flags & !7 != 0 {
        let what = b"ntdll.dll!NtFlushBuffersFileEx(unknown flags)";
        GalaRecordMissing(what.as_ptr(), what.len(), 2, flags.into());
    }
    NtFlushBuffersFile(h, iosb)
}

/// RtlGetLastNtStatus(): TEB.LastStatusValue.
#[unsafe(no_mangle)]
pub extern "system" fn RtlGetLastNtStatus() -> u32 {
    last_status()
}

/// RtlNtStatusToDosError(Status): the Win32 error for an NTSTATUS
/// (ERROR_MR_MID_NOT_FOUND, 317, for statuses without one). As Windows'
/// does, it keeps `status` in TEB.LastStatusValue (RtlGetLastNtStatus).
#[unsafe(no_mangle)]
pub extern "system" fn RtlNtStatusToDosError(status: u32) -> u32 {
    set_last_status(status);
    if (0xc000_00ef..=0xc000_00fa).contains(&status) {
        return 87; // STATUS_INVALID_PARAMETER_1..12
    }
    match STATUS_TO_ERROR.iter().find(|&&(s, _)| s == status) {
        Some(&(_, error)) => error,
        None => {
            GalaRecordMissing(
                b"ntdll.dll!RtlNtStatusToDosError".as_ptr(),
                31,
                2,
                u64::from(status),
            );
            317
        }
    }
}

/// RtlGetCurrentPeb(): this process's PEB.
#[unsafe(no_mangle)]
pub extern "system" fn RtlGetCurrentPeb() -> usize {
    peb()
}

/// RtlGetVersion(*OSVERSIONINFO[EX]W): the version KUSER_SHARED_DATA
/// reports (NtMajorVersion +0x26c, NtMinorVersion +0x270, NtBuildNumber
/// +0x260), platform VER_PLATFORM_WIN32_NT, no service pack; the EX fields
/// (when dwOSVersionInfoSize says so) as a workstation.
///
/// # Safety
/// `info` must point to an OSVERSIONINFOW (276 bytes) or OSVERSIONINFOEXW
/// (284 bytes) whose first field is its size.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RtlGetVersion(info: *mut u32) -> u32 {
    // SAFETY: forwarded to the caller; KUSER_SHARED_DATA is always mapped.
    unsafe {
        let size = *info;
        if size != 276 && size != 284 {
            return 0xc000_000d; // STATUS_INVALID_PARAMETER
        }
        let kuser = |offset: usize| core::ptr::read_volatile((0x7ffe_0000 + offset) as *const u32);
        *info.add(1) = kuser(0x26c);
        *info.add(2) = kuser(0x270);
        *info.add(3) = kuser(0x260) & 0xffff;
        *info.add(4) = 2; // VER_PLATFORM_WIN32_NT
        core::ptr::write_bytes(info.add(5).cast::<u8>(), 0, 256); // szCSDVersion
        if size == 284 {
            // wServicePackMajor/Minor, wSuiteMask, wProductType
            // (VER_NT_WORKSTATION), wReserved.
            let ex = info.cast::<u8>().add(276);
            core::ptr::write_bytes(ex, 0, 8);
            *ex.add(6) = 1;
        }
    }
    STATUS_SUCCESS
}

/// The update build revision the registry seed gives
/// (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\UBR).
const UBR: u64 = 1;

/// RtlGetDeviceFamilyInfoEnum(*uap_info, *family, *form): the version as
/// major.minor.build.revision in 16-bit fields (major highest), the
/// device family DEVICEFAMILYINFOENUM_DESKTOP (3) and the form
/// DEVICEFAMILYDEVICEFORM_UNKNOWN (0); each output optional.
///
/// # Safety
/// Each non-null output must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RtlGetDeviceFamilyInfoEnum(
    uap_info: *mut u64,
    family: *mut u32,
    form: *mut u32,
) {
    // SAFETY: KUSER_SHARED_DATA (as RtlGetVersion reads it); the caller's
    // outputs, each written only when given.
    unsafe {
        let kuser = |offset: usize| {
            u64::from(core::ptr::read_volatile((0x7ffe_0000 + offset) as *const u32))
        };
        if !uap_info.is_null() {
            *uap_info =
                kuser(0x26c) << 48 | kuser(0x270) << 32 | (kuser(0x260) & 0xffff) << 16 | UBR;
        }
        if !family.is_null() {
            *family = 3;
        }
        if !form.is_null() {
            *form = 0;
        }
    }
}

/// RtlGetNtVersionNumbers(*Major, *Minor, *Build): the pinned build's
/// version (KUSER_SHARED_DATA has the same numbers), with 0xF0000000 in
/// the build number as a free (release) build reports it.
#[unsafe(no_mangle)]
pub extern "system" fn RtlGetNtVersionNumbers(major: *mut u32, minor: *mut u32, build: *mut u32) {
    // SAFETY: KUSER_SHARED_DATA (0x7ffe0000): NtMajorVersion at +0x26c,
    // NtMinorVersion at +0x270, NtBuildNumber at +0x260; the caller's
    // pointers (each may be null).
    unsafe {
        let kuser = 0x7ffe_0000usize;
        let values = [
            (major, rd32(kuser + 0x26c)),
            (minor, rd32(kuser + 0x270)),
            (build, rd32(kuser + 0x260) | 0xf000_0000),
        ];
        for (p, v) in values {
            if !p.is_null() {
                *p = v;
            }
        }
    }
}

/// IMAGE_OPTIONAL_HEADER.Subsystem (the same offset in PE32 and PE32+)
/// of a native program (IMAGE_SUBSYSTEM_NATIVE), which the startup gives
/// ntdll alone.
const OPTIONAL_SUBSYSTEM: usize = 68;
const IMAGE_SUBSYSTEM_NATIVE: u16 = 1;

/// Loads kernel32 for the process, before the executable's imports, as
/// Windows' startup does for every process but a native one whatever
/// the executable imports (ARCHITECTURE "The module graph"): a program
/// whose import table is empty still finds, in load order, itself,
/// ntdll, kernel32 and kernelbase (which kernel32 imports), kernelbase
/// initialized before kernel32 and kernel32's DllMain run before any DLL
/// of the executable's. Loaded as an import is (pinned, DllMain with the
/// initial context), so the executable's own import of kernel32 finds
/// it loaded. The kernel's log hears of it (`GalaStartupModule`) when
/// the executable does not import kernel32 itself, and when the load
/// fails, which ends the process as a missing import would: the
/// loader's `missing dll` or `load failed` row names the DLL.
fn load_kernel32(image: usize) -> Result<(), u32> {
    let pe = image + rd32(image + 0x3c) as usize;
    // SAFETY: the executable's optional header, mapped with its image.
    let subsystem = unsafe { ((pe + 24 + OPTIONAL_SUBSYSTEM) as *const u16).read_unaligned() };
    if subsystem == IMAGE_SUBSYSTEM_NATIVE {
        return Ok(());
    }
    const KERNEL32: &[u8] = b"kernel32.dll";
    let loaded = load_module(KERNEL32, Search::Default).map(|_| ());
    let imported = imports_dll(image, KERNEL32);
    let status = loaded.err().unwrap_or(STATUS_SUCCESS);
    if !imported || status != STATUS_SUCCESS {
        GalaStartupModule(KERNEL32.as_ptr(), KERNEL32.len(), status, u32::from(imported));
    }
    loaded
}

/// Whether an import descriptor of the image at `base` names `dll` (a
/// normalized module name: lowercase, with its extension).
fn imports_dll(base: usize, dll: &[u8]) -> bool {
    let (rva, _) = directory(base, 1);
    if rva == 0 {
        return false;
    }
    let mut desc = base + rva;
    while rd32(desc + 12) != 0 {
        let mut name = [0u8; MAX_NAME];
        let named = c_str(base + rd32(desc + 12) as usize).iter().map(|&b| u16::from(b));
        if normalize(named, &mut name).is_ok_and(|n| &name[..n] == dll) {
            return true;
        }
        desc += 20;
    }
    false
}

/// The initial thread's CONTEXT while the process starts (DllMain's
/// lpvReserved for the DLLs loaded with the program).
static INITIAL_CONTEXT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// The initial thread's first user-mode instruction.
///
/// # Safety
/// Called by the kernel with a valid CONTEXT.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LdrInitializeThunk(context: *const u8, ntdll_base: usize) -> ! {
    // SAFETY: the kernel passes a readable CONTEXT; the state is only
    // written here, before any other thread exists.
    unsafe {
        let pc = (context.add(CONTEXT_PC) as *const usize).read_unaligned();
        let state = &raw mut GalaTestNtdllState;
        let calls = (*state)[3];
        state.write_volatile([MAGIC, ntdll_base as u64, pc as u64, calls + 1]);
    }
    let image = image_base();
    // PEB.LoaderLock: where programs find the loader lock's owner; the
    // PEB's own lock.
    // SAFETY: the PEB, writable by the process.
    unsafe {
        ((peb() + PEB_LOADER_LOCK) as *mut usize).write(&raw const LOADER_LOCK as usize);
        ((peb() + PEB_FAST_PEB_LOCK) as *mut usize).write(&raw const rtl::PEB_LOCK as usize);
    }
    // The process heap, before any DLL's code runs.
    heap::create_process_heap();
    INITIAL_CONTEXT.store(context as usize, core::sync::atomic::Ordering::Relaxed);
    let started = with_loader_lock(|| {
        register_startup_modules(ntdll_base, image)?;
        // The executable's TLS (and this thread's blocks) before its
        // imports load; its TLS callbacks after their DllMains.
        tls::process_init(image);
        // SetDllDirectory's directory of the program that started this one.
        let inherited = unicode_at(rdp(peb() + PEB_PROCESS_PARAMETERS) + PARAMS_DLL_PATH);
        if !inherited.is_empty() && inherited.len() < MAX_PATH {
            // SAFETY: under the loader lock.
            unsafe { (*DLL_DIRECTORY.0.get()).set(inherited) };
        }
        SYSTEM_FIRST.store(system_first(), core::sync::atomic::Ordering::Relaxed);
        STARTUP.store(true, core::sync::atomic::Ordering::Relaxed);
        // Whoever reads manifests is kernel32, so the program's follows it.
        let bound = load_kernel32(image)
            .and_then(|()| contexts::start(image))
            .and_then(|()| bind_imports(image, None));
        STARTUP.store(false, core::sync::atomic::Ordering::Relaxed);
        bound?;
        tls::callbacks(image, tls::DLL_PROCESS_ATTACH);
        Ok(())
    });
    if let Err(status) = started {
        NtTerminateProcess(-1, status);
    }
    // TestAlert, as Windows' loader: user APCs queued during
    // initialization (DllMain, TLS callbacks) run before the entry point.
    NtContinue(context, 1);
    // NtContinue only returns on failure.
    loop {
        core::hint::spin_loop();
    }
}

/// VerSetConditionMask: three condition bits for each VER_* type bit,
/// at three times the bit's index, and bit 63 set once a condition is
/// (Windows 11 25H2: (0, VER_MAJORVERSION, VER_GREATER_EQUAL) is
/// 0x8000000000000018; with no type bit the mask is returned as it is,
/// which is not measured). kernel32 forwards here, as on Windows.
#[unsafe(no_mangle)]
pub extern "system" fn VerSetConditionMask(mask: u64, kind: u32, condition: u8) -> u64 {
    let mut mask = mask;
    for bit in 0..8 {
        if kind & (1 << bit) != 0 {
            let shift = 3 * bit;
            mask = (mask & !(7 << shift)) | (u64::from(condition & 7) << shift) | 1 << 63;
        }
    }
    mask
}

/// RtlVerifyVersionInfo(*VersionInfo, TypeMask, ConditionMask): compares
/// the requested OSVERSIONINFOEXW fields with the version RtlGetVersion
/// gives, the real one whatever the program's manifest (kernel32's
/// VerifyVersionInfoW compares with the version its manifest gets
/// instead; curl asks this one). Major, minor and service pack are
/// compared as one version when several are given, as documented; build
/// and platform each on their own. STATUS_REVISION_MISMATCH when they do
/// not match; STATUS_INVALID_PARAMETER for an empty TypeMask. The suite
/// and product type are not compared (recorded).
///
/// # Safety
/// `info` must point to an OSVERSIONINFOEXW (284 bytes).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RtlVerifyVersionInfo(info: *const u32, kind: u32, mask: u64) -> u32 {
    const STATUS_REVISION_MISMATCH: u32 = 0xc000_0059;
    if info.is_null() || kind == 0 || mask == 0 {
        return 0xc000_000d; // STATUS_INVALID_PARAMETER
    }
    if kind & (0x40 | 0x80) != 0 {
        let what = b"ntdll.dll!RtlVerifyVersionInfo(suite or product type)";
        GalaRecordMissing(what.as_ptr(), what.len(), 2, kind.into());
    }
    let mut system = [0u32; 71];
    system[0] = 284;
    // SAFETY: an OSVERSIONINFOEXW of the size it says; the caller's
    // OSVERSIONINFOEXW: major +4, minor +8, build +12, platform +16, service
    // pack major and minor at +276/+278 (WORDs).
    let (wanted, have) = unsafe {
        RtlGetVersion(system.as_mut_ptr());
        let fields = |v: *const u32| {
            let b = v.cast::<u8>();
            [
                *v.add(2),                                            // VER_MINORVERSION 0x1
                *v.add(1),                                            // VER_MAJORVERSION 0x2
                *v.add(3),                                            // VER_BUILDNUMBER 0x4
                *v.add(4),                                            // VER_PLATFORMID 0x8
                u32::from(b.add(278).cast::<u16>().read_unaligned()), // VER_SERVICEPACKMINOR 0x10
                u32::from(b.add(276).cast::<u16>().read_unaligned()), // VER_SERVICEPACKMAJOR 0x20
            ]
        };
        (fields(info), fields(system.as_ptr()))
    };
    let condition = |bit: u32| (mask >> (3 * bit.trailing_zeros())) & 7;
    let compare = |cond: u64, system: u64, wanted: u64| match cond {
        1 => system == wanted, // VER_EQUAL
        2 => system > wanted,  // VER_GREATER
        3 => system >= wanted, // VER_GREATER_EQUAL
        4 => system < wanted,  // VER_LESS
        5 => system <= wanted, // VER_LESS_EQUAL
        _ => false,
    };
    // Major/minor/service pack as one number, with the condition of the
    // most significant one given.
    let version_bits = kind & (0x1 | 0x2 | 0x10 | 0x20);
    if version_bits != 0 {
        let lead =
            [0x2, 0x1, 0x20, 0x10].into_iter().find(|&b| version_bits & b != 0).unwrap_or(0x2);
        let pack = |f: &[u32; 6]| {
            let get = |bit: u32| {
                if kind & bit != 0 { u64::from(f[bit.trailing_zeros() as usize]) } else { 0 }
            };
            (get(0x2) << 48) | (get(0x1) << 32) | (get(0x20) << 16) | get(0x10)
        };
        if !compare(condition(lead), pack(&have), pack(&wanted)) {
            return STATUS_REVISION_MISMATCH;
        }
    }
    for bit in [0x4u32, 0x8] {
        let i = bit.trailing_zeros() as usize;
        if kind & bit != 0 && !compare(condition(bit), have[i].into(), wanted[i].into()) {
            return STATUS_REVISION_MISMATCH;
        }
    }
    STATUS_SUCCESS
}

/// PVECTORED_EXCEPTION_HANDLER: LONG (PEXCEPTION_POINTERS).
type VectoredHandler = extern "system" fn(*mut ExceptionPointers) -> i32;

#[repr(C)]
pub struct ExceptionPointers {
    record: *mut u8,
    context: *mut u8,
}

// The exception dispatchers' (dispatch.rs, seh_x86.rs).
const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
const MAX_HANDLERS: usize = 16;

/// Registered vectored handlers in call order, as (cookie, handler): the
/// exception handlers and the continue handlers, and the next cookie.
struct HandlerTables {
    exception: [(usize, usize); MAX_HANDLERS],
    continue_: [(usize, usize); MAX_HANDLERS],
    next: usize,
}

/// The tables behind a spinlock (threads register and dispatch at the same
/// time; the critical sections are short and never block).
struct Handlers {
    lock: core::sync::atomic::AtomicBool,
    tables: core::cell::UnsafeCell<HandlerTables>,
}

// SAFETY: `tables` is only accessed with `lock` held (see `with_handlers`).
unsafe impl Sync for Handlers {}

static HANDLERS: Handlers = Handlers {
    lock: core::sync::atomic::AtomicBool::new(false),
    tables: core::cell::UnsafeCell::new(HandlerTables {
        exception: [(0, 0); MAX_HANDLERS],
        continue_: [(0, 0); MAX_HANDLERS],
        next: 1,
    }),
};

fn with_handlers<R>(f: impl FnOnce(&mut HandlerTables) -> R) -> R {
    use core::sync::atomic::Ordering;
    while HANDLERS
        .lock
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    // SAFETY: the lock is held, so this is the only reference.
    let result = f(unsafe { &mut *HANDLERS.tables.get() });
    HANDLERS.lock.store(false, Ordering::Release);
    result
}

fn add_handler(continue_: bool, first: u32, handler: VectoredHandler) -> *mut core::ffi::c_void {
    with_handlers(|t| {
        let cookie = t.next;
        let table = if continue_ { &mut t.continue_ } else { &mut t.exception };
        let used = table.iter().take_while(|e| e.0 != 0).count();
        if used == MAX_HANDLERS {
            return core::ptr::null_mut();
        }
        let entry = (cookie, handler as usize);
        if first != 0 {
            table.copy_within(0..used, 1);
            table[0] = entry;
        } else {
            table[used] = entry;
        }
        t.next += 1;
        cookie as *mut core::ffi::c_void
    })
}

fn remove_handler(continue_: bool, cookie: *mut core::ffi::c_void) -> u32 {
    with_handlers(|t| {
        let table = if continue_ { &mut t.continue_ } else { &mut t.exception };
        let Some(i) = table.iter().position(|e| e.0 != 0 && e.0 == cookie as usize) else {
            return 0;
        };
        table.copy_within(i + 1.., i);
        table[MAX_HANDLERS - 1] = (0, 0);
        1
    })
}

/// RtlAddVectoredExceptionHandler(First, Handler): the cookie, or null if
/// the table is full.
#[unsafe(no_mangle)]
pub extern "system" fn RtlAddVectoredExceptionHandler(
    first: u32,
    handler: VectoredHandler,
) -> *mut core::ffi::c_void {
    add_handler(false, first, handler)
}

/// RtlRemoveVectoredExceptionHandler(Handle): nonzero if it was registered.
#[unsafe(no_mangle)]
pub extern "system" fn RtlRemoveVectoredExceptionHandler(cookie: *mut core::ffi::c_void) -> u32 {
    remove_handler(false, cookie)
}

/// RtlAddVectoredContinueHandler(First, Handler).
#[unsafe(no_mangle)]
pub extern "system" fn RtlAddVectoredContinueHandler(
    first: u32,
    handler: VectoredHandler,
) -> *mut core::ffi::c_void {
    add_handler(true, first, handler)
}

#[unsafe(no_mangle)]
pub extern "system" fn RtlRemoveVectoredContinueHandler(cookie: *mut core::ffi::c_void) -> u32 {
    remove_handler(true, cookie)
}

/// Calls the handlers of one table in order; whether one of them returned
/// EXCEPTION_CONTINUE_EXECUTION. The exception dispatchers'. `asked`
/// counts the handlers it reached, which the crash report needs to tell
/// a table nothing registered from one whose handlers all declined
/// (`Walk`).
fn call_handlers(
    table: &[(usize, usize)],
    pointers: &mut ExceptionPointers,
    asked: &mut u32,
) -> bool {
    for &(cookie, raw) in table {
        if cookie == 0 {
            break;
        }
        *asked += 1;
        // SAFETY: handlers were registered as `VectoredHandler`s.
        let handler: VectoredHandler = unsafe { core::mem::transmute(raw) };
        if handler(pointers) == EXCEPTION_CONTINUE_EXECUTION {
            return true;
        }
    }
    false
}

/// strlen (exported by ntdll, as on Windows; gala's DLLs import it).
///
/// # Safety
/// `s` must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strlen(s: *const u8) -> usize {
    let mut n = 0;
    // SAFETY: forwarded to the caller. Volatile so that this loop is not
    // itself turned into a call to strlen.
    unsafe {
        while core::ptr::read_volatile(s.add(n)) != 0 {
            n += 1;
        }
    }
    n
}

/// memcmp(a, b, n)
///
/// # Safety
/// Both ranges must be readable for `n` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    for i in 0..n {
        // SAFETY: within the caller-guaranteed ranges.
        let (x, y) = unsafe { (*a.add(i), *b.add(i)) };
        if x != y {
            return i32::from(x) - i32::from(y);
        }
    }
    0
}

/// MSVC marker symbol that object files using floating point reference.
#[unsafe(no_mangle)]
#[used]
pub static _fltused: i32 = 0;

/// Unwind personality referenced by the prebuilt `core` library's unwind
/// tables. With `panic = abort` nothing unwinds, so it is never called.
#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    NtTerminateProcess(-1, 0xc000_0409);
    loop {
        core::hint::spin_loop();
    }
}

/// Entry point required by our link flags; a DllMain that does nothing.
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

// The loader's exports, each under the loader lock.

/// LdrLoadDll(DllPath, DllCharacteristics, DllName, *DllHandle).
///
/// # Safety
/// As for the functions it wraps: valid UNICODE_STRING and output.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LdrLoadDll(
    path: *const u16,
    characteristics: *const u32,
    name: *const UnicodeString,
    handle: *mut usize,
) -> u32 {
    // SAFETY: the caller's arguments, passed on.
    with_loader_lock(|| unsafe { ldr_load_dll(path, characteristics, name, handle) })
}

/// LdrGetDllHandle(DllPath, DllCharacteristics, DllName, *DllHandle).
///
/// # Safety
/// As for `LdrLoadDll`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LdrGetDllHandle(
    path: *const u16,
    characteristics: *const u32,
    name: *const UnicodeString,
    handle: *mut usize,
) -> u32 {
    // SAFETY: as above.
    with_loader_lock(|| unsafe { ldr_get_dll_handle(path, characteristics, name, handle) })
}

/// LdrGetProcedureAddress(DllHandle, ProcedureName, ProcedureNumber,
/// *ProcedureAddress).
///
/// # Safety
/// `module` must be a loaded image, `name` null or a valid ANSI_STRING,
/// `address` writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LdrGetProcedureAddress(
    module: usize,
    name: *const AnsiString,
    ordinal: u32,
    address: *mut usize,
) -> u32 {
    // SAFETY: as above.
    with_loader_lock(|| unsafe { ldr_get_procedure_address(module, name, ordinal, address) })
}

/// LdrUnloadDll(DllHandle).
#[unsafe(no_mangle)]
pub extern "system" fn LdrUnloadDll(module: usize) -> u32 {
    with_loader_lock(|| ldr_unload_dll(module))
}

/// LdrAddDllDirectory(*Directory, *Cookie) (kernel32's AddDllDirectory):
/// a directory searched with LOAD_LIBRARY_SEARCH_USER_DIRS or
/// _DEFAULT_DIRS, for the DLL and its dependencies. A full path (a drive
/// and a separator) only; STATUS_INVALID_PARAMETER otherwise,
/// STATUS_NO_MEMORY when all slots are taken.
///
/// # Safety
/// `dir` must point at a valid UNICODE_STRING and `cookie` be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LdrAddDllDirectory(
    dir: *const UnicodeString,
    cookie: *mut usize,
) -> u32 {
    const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
    if dir.is_null() || cookie.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's UNICODE_STRING.
    let text = unsafe {
        let us = &*dir;
        if us.buffer.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        core::slice::from_raw_parts(us.buffer, usize::from(us.length) / 2)
    };
    let sep = |c: u16| c == u16::from(b'\\') || c == u16::from(b'/');
    if text.len() < 3 || text[1] != u16::from(b':') || !sep(text[2]) || text.len() + 1 > MAX_PATH {
        return STATUS_INVALID_PARAMETER;
    }
    with_loader_lock(|| {
        // SAFETY: under the loader lock.
        let list = unsafe { &mut *USER_DIR_LIST.0.get() };
        let Some(slot) = list.iter().position(|(_, len)| *len == 0) else {
            return STATUS_NO_MEMORY;
        };
        let (buf, len) = &mut list[slot];
        buf[..text.len()].copy_from_slice(text);
        *len = text.len();
        if !sep(buf[*len - 1]) {
            buf[*len] = u16::from(b'\\');
            *len += 1;
        }
        // SAFETY: the caller's cookie.
        unsafe { cookie.write(slot + 1) };
        STATUS_SUCCESS
    })
}

/// LdrRemoveDllDirectory(Cookie) (RemoveDllDirectory): takes the directory
/// out of the search; STATUS_INVALID_PARAMETER for an unknown cookie.
#[unsafe(no_mangle)]
pub extern "system" fn LdrRemoveDllDirectory(cookie: usize) -> u32 {
    with_loader_lock(|| {
        // SAFETY: under the loader lock.
        let list = unsafe { &mut *USER_DIR_LIST.0.get() };
        match cookie.checked_sub(1).and_then(|i| list.get_mut(i)) {
            Some((_, len)) if *len != 0 => {
                *len = 0;
                STATUS_SUCCESS
            }
            _ => 0xc000_000d,
        }
    })
}

/// LdrSetDllDirectory(*Directory): the directory searched for DLLs after
/// the executable's, and by the programs started from here on (kernel32's
/// SetDllDirectoryW); empty: none, and like any other it takes the current
/// directory out of the search; without a buffer: the standard search.
///
/// # Safety
/// `dir` must be null or point at a valid UNICODE_STRING.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LdrSetDllDirectory(dir: *const UnicodeString) -> u32 {
    // SAFETY: the caller's UNICODE_STRING.
    let text: Option<&[u16]> = unsafe {
        dir.as_ref()
            .filter(|us| !us.buffer.is_null())
            .map(|us| core::slice::from_raw_parts(us.buffer, usize::from(us.length) / 2))
    };
    // Room for a backslash after it.
    if text.is_some_and(|t| t.len() + 1 > MAX_PATH) {
        return 0xc000_0106; // STATUS_NAME_TOO_LONG
    }
    with_loader_lock(|| {
        // SAFETY: under the loader lock.
        let own = unsafe { &mut *DLL_DIRECTORY.0.get() };
        match text {
            Some(text) => own.set(text),
            None => *own = NO_DIRECTORY,
        }
    });
    STATUS_SUCCESS
}

/// LdrGetDllDirectory(*Directory): the directory LdrSetDllDirectory set
/// (empty if none) into the caller's buffer, NUL-terminated if room;
/// STATUS_BUFFER_TOO_SMALL (Length: what is needed) if it does not fit.
///
/// # Safety
/// `dir` must point at a UNICODE_STRING with a writable buffer of
/// MaximumLength bytes.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LdrGetDllDirectory(dir: *mut UnicodeString) -> u32 {
    with_loader_lock(|| {
        // SAFETY: under the loader lock.
        let own = unsafe { &*DLL_DIRECTORY.0.get() };
        let (buf, n) = (&own.path, own.given);
        // SAFETY: the caller's UNICODE_STRING and buffer.
        unsafe {
            let us = &mut *dir;
            us.length = (2 * n) as u16;
            if usize::from(us.maximum_length) < 2 * n + 2 {
                return 0xc000_0023; // STATUS_BUFFER_TOO_SMALL
            }
            core::ptr::copy_nonoverlapping(buf.as_ptr(), us.buffer.cast_mut(), n);
            *us.buffer.cast_mut().add(n) = 0;
        }
        STATUS_SUCCESS
    })
}

/// LdrGetDllFullName(DllHandle, *FullDllName): the file a module was
/// loaded from (the executable's for a null handle) into the caller's
/// UNICODE_STRING buffer; STATUS_BUFFER_TOO_SMALL (with the length
/// needed) if it does not fit, STATUS_DLL_NOT_FOUND for an unknown handle.
///
/// # Safety
/// `name` must point at a UNICODE_STRING with a writable buffer of
/// MaximumLength bytes.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LdrGetDllFullName(module: usize, name: *mut UnicodeString) -> u32 {
    let base = if module == 0 { image_base() } else { module };
    with_loader_lock(|| {
        let found = with_modules(|m| {
            m.iter().find(|m| m.base == base && base != 0).map(|m| (m.path, m.path_len))
        });
        let Some((path, n)) = found else { return STATUS_DLL_NOT_FOUND };
        // SAFETY: the caller's UNICODE_STRING and buffer.
        unsafe {
            let us = &mut *name;
            us.length = (2 * n) as u16;
            if usize::from(us.maximum_length) < 2 * n {
                return 0xc000_0023; // STATUS_BUFFER_TOO_SMALL
            }
            core::ptr::copy_nonoverlapping(path.as_ptr(), us.buffer.cast_mut(), n);
            if usize::from(us.maximum_length) >= 2 * n + 2 {
                *us.buffer.cast_mut().add(n) = 0;
            }
        }
        STATUS_SUCCESS
    })
}

/// LdrAddRefDll(Flags, DllHandle): another reference on a loaded module;
/// LDR_ADDREF_DLL_PIN (1) pins it for the process's lifetime.
#[unsafe(no_mangle)]
pub extern "system" fn LdrAddRefDll(flags: u32, module: usize) -> u32 {
    with_loader_lock(|| {
        with_modules(|m| match m.iter_mut().find(|m| m.base == module && module != 0) {
            Some(entry) => {
                if flags & 1 != 0 {
                    entry.refs = PINNED;
                } else if entry.refs != PINNED {
                    entry.refs += 1;
                }
                STATUS_SUCCESS
            }
            None => STATUS_DLL_NOT_FOUND,
        })
    })
}
