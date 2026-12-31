//! Process and thread information Chromium's start-up reads and sets
//! (ROADMAP BR): mitigation policies, Get/SetProcessInformation,
//! Get/SetThreadInformation, heap information, power requests, the
//! working-set query, session ids, processor counts and a few small
//! queries.
//!
//! The kernel keeps mitigation policies and holds the program to them
//! (nt::mitigation), and memory priorities and power throttling, which
//! only steer Windows' memory manager and scheduler (nt::hints). The
//! shutdown order is kept here and changes nothing in gala.

use super::*;
use core::sync::atomic::{AtomicU32, Ordering};

const ERROR_NOT_FOUND: u32 = 1168;
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const ERROR_BAD_LENGTH: u32 = 24;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtSetInformationProcess(process: Handle, class: u32, buf: *const u8, len: u32) -> u32;
}

/// NtQueryInformationProcess(`class`) into `out`, which may say what is
/// asked for.
fn query_process<T>(process: Handle, class: u32, out: &mut T) -> Result<(), u32> {
    // SAFETY: a buffer of ours, of its size.
    let status = unsafe {
        NtQueryInformationProcess(
            process as isize,
            class,
            (&raw mut *out).cast(),
            size_of::<T>() as u32,
            core::ptr::null_mut(),
        )
    };
    if status == STATUS_SUCCESS { Ok(()) } else { Err(status) }
}

// ---- Mitigation policies ----------------------------------------------

/// PROCESS_MITIGATION_POLICY values with rules of their own here.
const PROCESS_DEP_POLICY: u32 = 0;
const PROCESS_MITIGATION_OPTIONS_MASK: u32 = 5;
const PROCESS_SEHOP_POLICY: u32 = 18;
/// Those SetProcessMitigationPolicy does not take: what a program is
/// started with or never has.
const NOT_TO_SET: [u32; 5] = [PROCESS_MITIGATION_OPTIONS_MASK, 11, 12, 17, PROCESS_SEHOP_POLICY];
/// ProcessMitigationPolicy: { ULONG Policy; ULONG Flags }.
const MITIGATION_POLICY_CLASS: u32 = 52;
/// ProcessExecuteFlags: MEM_EXECUTE_OPTION_*.
const EXECUTE_FLAGS_CLASS: u32 = 34;

/// PROCESS_MITIGATION_DEP_POLICY's flags (Enable 1,
/// DisableAtlThunkEmulation 2) and whether they are there for good.
pub(crate) fn dep_flags(process: Handle) -> Result<(u32, bool), u32> {
    let mut v = 0u32;
    query_process(process, EXECUTE_FLAGS_CLASS, &mut v)?;
    Ok((v & 1 | (v & 4) >> 1, v & 8 != 0))
}

/// GetProcessMitigationPolicy(hProcess, MitigationPolicy, lpBuffer,
/// dwLength): a DWORD of flags, but for DEP { DWORD Flags; BOOLEAN
/// Permanent } and for the mask of the options there are a ULONG64 or
/// more.
#[unsafe(no_mangle)]
pub extern "system" fn GetProcessMitigationPolicy(
    process: Handle,
    policy: u32,
    buffer: *mut c_void,
    length: usize,
) -> Bool {
    let right = match policy {
        PROCESS_DEP_POLICY => length == 8,
        PROCESS_MITIGATION_OPTIONS_MASK => length >= 8,
        _ => length == 4 && policy <= PROCESS_SEHOP_POLICY,
    };
    if !right || buffer.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let out = buffer.cast::<u32>();
    // SAFETY (each write): the caller's buffer of `length` bytes.
    match policy {
        PROCESS_DEP_POLICY => match dep_flags(process) {
            Ok((flags, permanent)) => unsafe {
                out.write_unaligned(flags);
                buffer.cast::<u8>().add(4).write(u8::from(permanent));
            },
            Err(status) => return fail(status, FALSE),
        },
        // PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY's two words.
        PROCESS_MITIGATION_OPTIONS_MASK => unsafe {
            let mask = [0x3333_3333_3333_3303u64, 0x0333_3333_3333_3330];
            let n = length.min(size_of_val(&mask));
            core::ptr::copy_nonoverlapping(mask.as_ptr().cast::<u8>(), buffer.cast(), n);
            core::ptr::write_bytes(buffer.cast::<u8>().add(n), 0, length - n);
        },
        // EnableSehop.
        PROCESS_SEHOP_POLICY => unsafe { out.write_unaligned(1) },
        _ => {
            let mut info = [policy, 0];
            if let Err(status) = query_process(process, MITIGATION_POLICY_CLASS, &mut info) {
                return fail(status, FALSE);
            }
            unsafe { out.write_unaligned(info[1]) };
        }
    }
    TRUE
}

/// SetProcessMitigationPolicy(MitigationPolicy, lpBuffer, dwLength): what
/// the program gives up from now on, by the kernel's rules.
#[unsafe(no_mangle)]
pub extern "system" fn SetProcessMitigationPolicy(
    policy: u32,
    buffer: *const c_void,
    length: usize,
) -> Bool {
    if buffer.is_null() || policy > PROCESS_SEHOP_POLICY || NOT_TO_SET.contains(&policy) {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    if policy == PROCESS_DEP_POLICY {
        // Always on, for good (SetProcessDEPPolicy).
        return super::process::SetProcessDEPPolicy(1);
    }
    if length != 4 {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's four bytes; a buffer of ours.
    let status = unsafe {
        let info = [policy, buffer.cast::<u32>().read_unaligned()];
        NtSetInformationProcess(
            GetCurrentProcess(),
            MITIGATION_POLICY_CLASS,
            info.as_ptr().cast(),
            size_of_val(&info) as u32,
        )
    };
    if status == STATUS_SUCCESS { TRUE } else { fail(status, FALSE) }
}

// ---- Process and thread information -----------------------------------

const PROCESS_MEMORY_PRIORITY: u32 = 0;
const PROCESS_POWER_THROTTLING: u32 = 4;
const PROCESS_PROTECTION_LEVEL_INFO: u32 = 7;
const PROCESS_MACHINE_TYPE_INFO: u32 = 9;

/// The service's class for a PROCESS_INFORMATION_CLASS, and its length:
/// ProcessPagePriority and ProcessPowerThrottlingState.
fn process_class(class: u32) -> Option<(u32, u32)> {
    match class {
        PROCESS_MEMORY_PRIORITY => Some((39, 4)),
        PROCESS_POWER_THROTTLING => Some((77, 12)),
        _ => None,
    }
}

/// SetProcessInformation(hProcess, ProcessInformationClass,
/// ProcessInformation, ProcessInformationSize): the memory priority (1 to
/// 5) and what may be throttled to save power; other classes are reported
/// and fail.
#[unsafe(no_mangle)]
pub extern "system" fn SetProcessInformation(
    process: Handle,
    class: u32,
    info: *const c_void,
    size: u32,
) -> Bool {
    if info.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let Some((class, _)) = process_class(class) else {
        unsupported(b"kernel32.dll!SetProcessInformation(class)", class.into());
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    };
    // SAFETY: the caller's buffer of `size` bytes.
    let status = unsafe { NtSetInformationProcess(process, class, info.cast(), size) };
    if status == STATUS_SUCCESS { TRUE } else { fail(status, FALSE) }
}

/// PROCESS_MACHINE_INFORMATION { USHORT ProcessMachine; USHORT Res0;
/// MACHINE_ATTRIBUTES } of `process`: a 64-bit program's machine runs in
/// user and kernel mode, a 32-bit one's in user mode, under WOW64.
fn machine_of(process: Handle) -> Result<[u32; 2], u32> {
    const NATIVE: u32 = if cfg!(target_arch = "aarch64") { 0xaa64 } else { 0x8664 };
    // ProcessWow64Information.
    let mut peb32 = 0usize;
    query_process(process, 26, &mut peb32)?;
    Ok(if peb32 != 0 { [0x14c, 1 | 4] } else { [NATIVE, 1 | 2] })
}

/// GetProcessInformation: the memory priority and what may be throttled
/// (as set), the protection level (none: gala has no protected processes)
/// and the machine type.
#[unsafe(no_mangle)]
pub extern "system" fn GetProcessInformation(
    process: Handle,
    class: u32,
    info: *mut c_void,
    size: u32,
) -> Bool {
    const PROTECTION_LEVEL_NONE: u32 = 0xffff_fffe;
    if info.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    if let Some((class, _)) = process_class(class) {
        // SAFETY: the caller's buffer of `size` bytes.
        let status = unsafe {
            NtQueryInformationProcess(
                process as isize,
                class,
                info.cast(),
                size,
                core::ptr::null_mut(),
            )
        };
        return if status == STATUS_SUCCESS { TRUE } else { fail(status, FALSE) };
    }
    let needed = match class {
        PROCESS_PROTECTION_LEVEL_INFO => 4,
        PROCESS_MACHINE_TYPE_INFO => 8,
        _ => {
            unsupported(b"kernel32.dll!GetProcessInformation(class)", class.into());
            return fail_with(ERROR_INVALID_PARAMETER, FALSE);
        }
    };
    if size != needed {
        return fail_with(ERROR_BAD_LENGTH, FALSE);
    }
    let machine = match machine_of(process) {
        Ok(machine) => machine,
        Err(status) => return fail(status, FALSE),
    };
    // SAFETY: the caller's buffer of `size` bytes.
    unsafe {
        if class == PROCESS_MACHINE_TYPE_INFO {
            info.cast::<[u32; 2]>().write_unaligned(machine);
        } else {
            info.cast::<u32>().write_unaligned(PROTECTION_LEVEL_NONE);
        }
    }
    TRUE
}

/// The service's classes for THREAD_INFORMATION_CLASS's four: the memory
/// priority, the absolute CPU priority (ThreadActualBasePriority), the
/// dynamic code policy and power throttling.
const THREAD_CLASSES: [u32; 4] = [24, 25, 42, THREAD_THROTTLING_CLASS];
const THREAD_THROTTLING_CLASS: u32 = 49;

/// SetThreadInformation(hThread, ThreadInformationClass,
/// ThreadInformation, ThreadInformationSize).
#[unsafe(no_mangle)]
pub extern "system" fn SetThreadInformation(
    thread: Handle,
    class: u32,
    info: *const c_void,
    size: u32,
) -> Bool {
    let Some(&class) = THREAD_CLASSES.get(class as usize).filter(|_| !info.is_null()) else {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    };
    // More than the throttling state's twelve bytes do too.
    let size = match (class, size) {
        (THREAD_THROTTLING_CLASS, ..12) => return fail_with(ERROR_INVALID_PARAMETER, FALSE),
        (THREAD_THROTTLING_CLASS, _) => 12,
        _ => size,
    };
    // SAFETY: the caller's buffer of `size` bytes.
    let status = unsafe { NtSetInformationThread(thread, class, info.cast(), size) };
    if status == STATUS_SUCCESS { TRUE } else { fail(status, FALSE) }
}

/// GetThreadInformation: what SetThreadInformation sets. A 32-bit
/// program's kernel does not tell it the throttling (WOW64 has no such
/// class to ask for), only that its size is wrong.
#[unsafe(no_mangle)]
pub extern "system" fn GetThreadInformation(
    thread: Handle,
    class: u32,
    info: *mut c_void,
    size: u32,
) -> Bool {
    let Some(&class) = THREAD_CLASSES.get(class as usize).filter(|_| !info.is_null()) else {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    };
    if class == THREAD_THROTTLING_CLASS && size != 12 {
        return fail_with(ERROR_BAD_LENGTH, FALSE);
    }
    // SAFETY: the caller's buffer of `size` bytes.
    let status = unsafe {
        NtQueryInformationThread(thread, class, info.cast(), size, core::ptr::null_mut())
    };
    if status == STATUS_SUCCESS { TRUE } else { fail(status, FALSE) }
}

static SHUTDOWN_LEVEL: AtomicU32 = AtomicU32::new(0x280);
static SHUTDOWN_FLAGS: AtomicU32 = AtomicU32::new(0);

/// SetProcessShutdownParameters(dwLevel, dwFlags): kept (gala shuts down
/// without asking processes, so the order changes nothing). Levels 0-0x4ff;
/// 0-0xff are reserved for the system (ERROR_INVALID_PARAMETER).
#[unsafe(no_mangle)]
pub extern "system" fn SetProcessShutdownParameters(level: u32, flags: u32) -> Bool {
    const SHUTDOWN_NORETRY: u32 = 1;
    if !(0x100..=0x4ff).contains(&level) || flags & !SHUTDOWN_NORETRY != 0 {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    SHUTDOWN_LEVEL.store(level, Ordering::Relaxed);
    SHUTDOWN_FLAGS.store(flags, Ordering::Relaxed);
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn GetProcessShutdownParameters(level: *mut u32, flags: *mut u32) -> Bool {
    if level.is_null() || flags.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's outputs.
    unsafe {
        *level = SHUTDOWN_LEVEL.load(Ordering::Relaxed);
        *flags = SHUTDOWN_FLAGS.load(Ordering::Relaxed);
    }
    TRUE
}

/// GetProcessHandleCount(hProcess, *pdwHandleCount): ProcessHandleCount.
#[unsafe(no_mangle)]
pub extern "system" fn GetProcessHandleCount(process: Handle, count: *mut u32) -> Bool {
    let mut n = 0u32;
    // SAFETY: a 4-byte buffer.
    let status = unsafe {
        NtQueryInformationProcess(
            process as isize,
            20,
            (&raw mut n).cast(),
            4,
            core::ptr::null_mut(),
        )
    };
    if status != STATUS_SUCCESS {
        return fail(status, FALSE);
    }
    if count.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's output.
    unsafe { *count = n };
    TRUE
}

// ProcessIdToSessionId and WTSGetActiveConsoleSessionId are in process.rs
// (RS B2: the caller's session).

/// QueryProcessCycleTime: the process's processor time scaled to cycles,
/// as QueryThreadCycleTime does.
#[unsafe(no_mangle)]
pub extern "system" fn QueryProcessCycleTime(process: Handle, cycles: *mut u64) -> Bool {
    let (mut created, mut exited, mut kernel, mut user) = (0u64, 0u64, 0u64, 0u64);
    if super::process::GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user)
        == FALSE
    {
        return FALSE;
    }
    if cycles.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's output.
    unsafe { *cycles = ((kernel + user) * 300).max(1) };
    TRUE
}

/// CheckRemoteDebuggerPresent: gala has no debuggers.
#[unsafe(no_mangle)]
pub extern "system" fn CheckRemoteDebuggerPresent(process: Handle, present: *mut Bool) -> Bool {
    if process.is_null() || present.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's output.
    unsafe { *present = FALSE };
    TRUE
}

/// GetFirmwareType(*FirmwareType): FirmwareTypeUefi (2) on a machine
/// whose UEFI variables the kernel reaches, else FirmwareTypeBios (1)
/// (`firmware::firmware_type`; gala-um and the browser answer as a BIOS
/// machine does).
#[unsafe(no_mangle)]
pub extern "system" fn GetFirmwareType(kind: *mut u32) -> Bool {
    if kind.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let firmware = super::firmware::firmware_type();
    // SAFETY: the caller's output.
    unsafe { *kind = firmware };
    TRUE
}

/// GetConsoleDisplayMode(*lpModeFlags): 0, a windowed console.
#[unsafe(no_mangle)]
pub extern "system" fn GetConsoleDisplayMode(flags: *mut u32) -> Bool {
    if flags.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's output.
    unsafe { *flags = 0 };
    TRUE
}

/// The processors of group `group` (0, or ALL_PROCESSOR_GROUPS): gala has
/// one group; 0 with ERROR_INVALID_PARAMETER for another group.
fn processors_in(group: u16) -> u32 {
    if group != 0 && group != 0xffff {
        return fail_with(ERROR_INVALID_PARAMETER, 0);
    }
    let mut info = core::mem::MaybeUninit::<SystemInfo>::zeroed();
    GetSystemInfo(info.as_mut_ptr());
    // SAFETY: GetSystemInfo filled it.
    unsafe { info.assume_init() }.number_of_processors
}

#[unsafe(no_mangle)]
pub extern "system" fn GetActiveProcessorCount(group: u16) -> u32 {
    processors_in(group)
}

/// GetMaximumProcessorCount: gala does not add processors while running,
/// so the active ones.
#[unsafe(no_mangle)]
pub extern "system" fn GetMaximumProcessorCount(group: u16) -> u32 {
    processors_in(group)
}

// ---- Heaps -------------------------------------------------------------

/// GetProcessHeaps(NumberOfHeaps, *ProcessHeaps): gala reports the process
/// heap (heaps made with HeapCreate are not listed; TODO).
#[unsafe(no_mangle)]
pub extern "system" fn GetProcessHeaps(count: u32, heaps: *mut Handle) -> u32 {
    if count >= 1 && !heaps.is_null() {
        // SAFETY: the caller's array of `count` handles.
        unsafe { *heaps = super::heap::GetProcessHeap() };
    }
    1
}

/// HeapSetInformation: HeapCompatibilityInformation 2 (the
/// low-fragmentation heap, which gala's heaps already behave as),
/// HeapEnableTerminationOnCorruption (gala's heap ends the process on
/// corruption anyway) and HeapOptimizeResources are accepted.
#[unsafe(no_mangle)]
pub extern "system" fn HeapSetInformation(
    _heap: Handle,
    class: u32,
    info: *const c_void,
    length: usize,
) -> Bool {
    match class {
        0 => {
            if info.is_null() || length < 4 {
                return fail_with(ERROR_INVALID_PARAMETER, FALSE);
            }
            // SAFETY: the caller's 4 bytes.
            let v = unsafe { info.cast::<u32>().read_unaligned() };
            if v != 2 && v != 0 {
                return fail_with(ERROR_INVALID_PARAMETER, FALSE);
            }
            TRUE
        }
        1 => TRUE,
        3 => {
            // HEAP_OPTIMIZE_RESOURCES_INFORMATION { Version (1), Flags }.
            if info.is_null() || length < 8 {
                return fail_with(ERROR_INVALID_PARAMETER, FALSE);
            }
            TRUE
        }
        _ => {
            unsupported(b"kernel32.dll!HeapSetInformation(class)", class.into());
            fail_with(ERROR_INVALID_PARAMETER, FALSE)
        }
    }
}

/// HeapLock/HeapUnlock: gala's heaps take their own lock for each call;
/// a program that holds a heap "locked" only needs the calls to succeed
/// (it walks or frees from one thread).
#[unsafe(no_mangle)]
pub extern "system" fn HeapLock(heap: Handle) -> Bool {
    if heap.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn HeapUnlock(heap: Handle) -> Bool {
    if heap.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    TRUE
}

// ---- Memory -------------------------------------------------------------

/// K32QueryWorkingSetEx(hProcess, pv, cb): for each
/// PSAPI_WORKING_SET_EX_INFORMATION { VirtualAddress, VirtualAttributes },
/// whether the page is resident. gala never pages out, so a committed page
/// is valid (Valid, ShareCount 1, Win32Protection, Shared for image and
/// mapped pages); other pages get 0.
#[unsafe(no_mangle)]
pub extern "system" fn K32QueryWorkingSetEx(process: Handle, pv: *mut usize, cb: u32) -> Bool {
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_PRIVATE: u32 = 0x2_0000;
    // An entry: VirtualAddress, VirtualAttributes (a ULONG_PTR).
    const ENTRY: usize = 2 * size_of::<usize>();
    if pv.is_null() || (cb as usize) < ENTRY {
        return fail_with(ERROR_BAD_LENGTH, FALSE);
    }
    for i in 0..cb as usize / ENTRY {
        // SAFETY: the caller's array of cb / ENTRY entries.
        let address = unsafe { pv.add(2 * i).read_unaligned() };
        let mut mbi = MemoryBasic::default();
        let n = super::runtime::VirtualQueryEx(
            process,
            address as *const c_void,
            (&raw mut mbi).cast(),
            size_of::<MemoryBasic>(),
        );
        if n == 0 && i == 0 && GetLastError() == ERROR_INVALID_HANDLE {
            return FALSE;
        }
        let (state, protect, kind) = (mbi.state, mbi.protect, mbi.kind);
        let mut attributes = 0usize;
        if n != 0 && state == MEM_COMMIT && protect & 0x01 == 0 {
            attributes = 1 | (1 << 1) | ((protect & 0x7ff) as usize) << 4;
            if kind != MEM_PRIVATE {
                attributes |= 1 << 15;
            }
        }
        // SAFETY: as above.
        unsafe { pv.add(2 * i + 1).write_unaligned(attributes) };
    }
    TRUE
}

const ERROR_INVALID_HANDLE: u32 = 6;

/// DiscardVirtualMemory(VirtualAddress, Size): the contents may be thrown
/// away; gala keeps them (allowed: the pages stay committed and their
/// contents are then undefined to the program). ERROR_SUCCESS.
#[unsafe(no_mangle)]
pub extern "system" fn DiscardVirtualMemory(address: *mut c_void, size: usize) -> u32 {
    if address.is_null() || size == 0 {
        return ERROR_INVALID_PARAMETER;
    }
    0
}

// ---- Power requests ----------------------------------------------------

/// PowerCreateRequest(REASON_CONTEXT*): a handle to close later; gala does
/// not sleep or turn the display off, so requests are kept by nobody (an
/// unnamed event stands for the request object).
#[unsafe(no_mangle)]
pub extern "system" fn PowerCreateRequest(context: *const c_void) -> Handle {
    if context.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, INVALID_HANDLE_VALUE);
    }
    let h = super::sync::CreateEventW(core::ptr::null_mut(), TRUE, FALSE, core::ptr::null());
    if h.is_null() { INVALID_HANDLE_VALUE } else { h }
}

/// PowerSetRequest(PowerRequest, RequestType): types 0-3.
#[unsafe(no_mangle)]
pub extern "system" fn PowerSetRequest(request: Handle, kind: u32) -> Bool {
    if request.is_null() || request == INVALID_HANDLE_VALUE || kind > 3 {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn PowerClearRequest(request: Handle, kind: u32) -> Bool {
    PowerSetRequest(request, kind)
}

// ---- Packages, pipes, threads ------------------------------------------

/// GetPackagesByPackageFamily: no packaged applications are installed on
/// gala; ERROR_SUCCESS with count 0.
#[unsafe(no_mangle)]
pub extern "system" fn GetPackagesByPackageFamily(
    _family: *const u16,
    count: *mut u32,
    _names: *mut *mut u16,
    buffer_length: *mut u32,
    _buffer: *mut u16,
) -> u32 {
    if count.is_null() || buffer_length.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: the caller's outputs.
    unsafe {
        *count = 0;
        *buffer_length = 0;
    }
    0
}

/// GetPackagePathByFullName: no package of that name (ERROR_NOT_FOUND).
#[unsafe(no_mangle)]
pub extern "system" fn GetPackagePathByFullName(
    name: *const u16,
    length: *mut u32,
    _path: *mut u16,
) -> u32 {
    if name.is_null() || length.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    ERROR_NOT_FOUND
}

/// ThreadWow64Context, and the size of its WOW64_CONTEXT.
const THREAD_WOW64_CONTEXT: u32 = 29;
const WOW64_CONTEXT_SIZE: u32 = 0x2cc;

/// Wow64GetThreadContext: the x86 registers of a 32-bit program's thread,
/// for a 64-bit caller (ERROR_INVALID_PARAMETER for any other thread).
#[unsafe(no_mangle)]
pub extern "system" fn Wow64GetThreadContext(thread: Handle, context: *mut c_void) -> Bool {
    // SAFETY: the caller's WOW64_CONTEXT, which the kernel checks.
    let status = unsafe {
        super::NtQueryInformationThread(
            thread,
            THREAD_WOW64_CONTEXT,
            context.cast(),
            WOW64_CONTEXT_SIZE,
            core::ptr::null_mut(),
        )
    };
    if status != STATUS_SUCCESS { fail(status, FALSE) } else { TRUE }
}

/// Wow64SetThreadContext: the other way.
#[unsafe(no_mangle)]
pub extern "system" fn Wow64SetThreadContext(thread: Handle, context: *const c_void) -> Bool {
    // SAFETY: the caller's WOW64_CONTEXT, which the kernel checks.
    let status = unsafe {
        super::NtSetInformationThread(
            thread,
            THREAD_WOW64_CONTEXT,
            context.cast(),
            WOW64_CONTEXT_SIZE,
        )
    };
    if status != STATUS_SUCCESS { fail(status, FALSE) } else { TRUE }
}

/// Wow64SuspendThread: SuspendThread (of any thread, as on Windows).
#[unsafe(no_mangle)]
pub extern "system" fn Wow64SuspendThread(thread: Handle) -> u32 {
    super::SuspendThread(thread)
}

// ---- Temporary file names -----------------------------------------------

// GetTempFileNameW is in lib.rs (`<pre><HEX>.tmp`, as Windows names them).

/// GetTempFileNameA: GetTempFileNameW with UTF-8 strings (gala's ANSI code
/// page).
#[unsafe(no_mangle)]
pub extern "system" fn GetTempFileNameA(
    path: *const u8,
    prefix: *const u8,
    unique: u32,
    out: *mut u8,
) -> u32 {
    const MAX: usize = 520;
    let (mut p, mut x, mut o) = ([0u16; MAX], [0u16; 8], [0u16; 261]);
    if path.is_null() || out.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, 0);
    }
    let Some(n) = super::sync::ansi_to_wide(path, &mut p[..MAX - 1]) else {
        return fail_with(ERROR_FILENAME_EXCED_RANGE, 0);
    };
    p[n] = 0;
    let prefix_w = if prefix.is_null() {
        core::ptr::null()
    } else {
        // Only the first three characters count.
        let mut short = [0u8; 4];
        let mut i = 0;
        // SAFETY: the caller's NUL-terminated string.
        unsafe {
            while i < 3 && *prefix.add(i) != 0 {
                short[i] = *prefix.add(i);
                i += 1;
            }
        }
        let m = super::sync::ansi_to_wide(short.as_ptr(), &mut x[..7]).unwrap_or(0);
        x[m] = 0;
        x.as_ptr()
    };
    let r = GetTempFileNameW(p.as_ptr(), prefix_w, unique, o.as_mut_ptr());
    if r == 0 {
        return 0;
    }
    let len = o.iter().position(|&c| c == 0).unwrap_or(260);
    // Path characters are ASCII or converted back to UTF-8.
    let mut written = 0;
    for &c in &o[..len] {
        let mut b = [0u8; 4];
        let s = char::from_u32(u32::from(c)).unwrap_or('?').encode_utf8(&mut b);
        if written + s.len() >= 260 {
            return fail_with(ERROR_BUFFER_OVERFLOW, 0);
        }
        // SAFETY: the caller's MAX_PATH buffer.
        unsafe { core::ptr::copy_nonoverlapping(s.as_ptr(), out.add(written), s.len()) };
        written += s.len();
    }
    // SAFETY: as above.
    unsafe { *out.add(written) = 0 };
    r
}

/// FindFirstFileExA: FindFirstFileExW with a UTF-8 name, the data
/// converted back.
#[unsafe(no_mangle)]
pub extern "system" fn FindFirstFileExA(
    name: *const u8,
    level: u32,
    data: *mut u8,
    op: u32,
    filter: *mut c_void,
    flags: u32,
) -> Handle {
    const MAX: usize = 1024;
    let mut buf = [0u16; MAX];
    if name.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, INVALID_HANDLE_VALUE);
    }
    let Some(n) = super::sync::ansi_to_wide(name, &mut buf[..MAX - 1]) else {
        return fail_with(ERROR_FILENAME_EXCED_RANGE, INVALID_HANDLE_VALUE);
    };
    buf[n] = 0;
    let mut w = [0u16; 296];
    let find =
        super::sysmem::FindFirstFileExW(buf.as_ptr(), level, w.as_mut_ptr(), op, filter, flags);
    if find != INVALID_HANDLE_VALUE {
        super::ansi::find_data_to_ansi(&w, data);
    }
    find
}

// ---- Power status, prefetch, mapped file names ---------------------------

/// GetSystemPowerStatus(lpSystemPowerStatus): the kernel's
/// SYSTEM_BATTERY_STATE (NtPowerInformation, from the firmware's AML)
/// in SYSTEM_POWER_STATUS's terms; battery saver off. Without a battery:
/// BatteryFlag 128, life unknown (255 and -1).
#[unsafe(no_mangle)]
pub extern "system" fn GetSystemPowerStatus(status: *mut u8) -> Bool {
    if status.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    #[cfg_attr(
        target_arch = "x86",
        link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
    )]
    #[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
    unsafe extern "system" {
        fn NtPowerInformation(
            level: u32,
            input: *const u8,
            input_length: u32,
            output: *mut u8,
            output_length: u32,
        ) -> u32;
    }
    // POWER_INFORMATION_LEVEL's SystemBatteryState.
    const SYSTEM_BATTERY_STATE: u32 = 5;
    let mut b = [0u8; 32];
    // SAFETY: no input; a 32-byte output.
    let r = unsafe {
        NtPowerInformation(SYSTEM_BATTERY_STATE, core::ptr::null(), 0, b.as_mut_ptr(), 32)
    };
    let s = if r == 0 { power_status(&b) } else { [1, 128, 255, 0, u32::MAX, u32::MAX] };
    // SYSTEM_POWER_STATUS: ACLineStatus, BatteryFlag, BatteryLifePercent,
    // SystemStatusFlag, BatteryLifeTime, BatteryFullLifeTime.
    // SAFETY: the caller's 12-byte structure.
    unsafe {
        for (i, &v) in s[..4].iter().enumerate() {
            *status.add(i) = v as u8;
        }
        status.add(4).cast::<u32>().write_unaligned(s[4]);
        status.add(8).cast::<u32>().write_unaligned(s[5]);
    }
    TRUE
}

/// SYSTEM_BATTERY_STATE (`b`) as SYSTEM_POWER_STATUS's six fields
/// (Microsoft's documentation of both): the flag's high (1) above 66
/// percent, low (2) below 33, critical (4, with low) below 5, charging
/// (8); no battery, 128 with the life unknown; the life times only while
/// on battery and discharging (-1 otherwise).
fn power_status(b: &[u8; 32]) -> [u32; 6] {
    let dword =
        |i: usize| u32::from_le_bytes([b[8 + 4 * i], b[9 + 4 * i], b[10 + 4 * i], b[11 + 4 * i]]);
    let (ac, present, charging, discharging) = (b[0] != 0, b[1] != 0, b[2] != 0, b[3] != 0);
    let (max, remaining, estimated) = (dword(0), dword(1), dword(3));
    if !present {
        return [u32::from(ac), 128, 255, 0, u32::MAX, u32::MAX];
    }
    let percent =
        if max == 0 { 255 } else { (u64::from(remaining.min(max)) * 100 / u64::from(max)) as u32 };
    let mut flag = match percent {
        255 => 0,
        p if p > 66 => 1,
        p if p < 5 => 2 | 4,
        p if p < 33 => 2,
        _ => 0,
    };
    if charging {
        flag |= 8;
    }
    if percent == 255 && !charging {
        flag = 255;
    }
    let (life, full) = if !ac && discharging && estimated != u32::MAX {
        // The whole charge at the rate now: the remaining time scaled.
        let full = if remaining == 0 {
            u32::MAX
        } else {
            (u64::from(estimated) * u64::from(max) / u64::from(remaining))
                .min(u64::from(u32::MAX - 1)) as u32
        };
        (estimated, full)
    } else {
        (u32::MAX, u32::MAX)
    };
    [u32::from(ac), flag, percent, 0, life, full]
}

/// PrefetchVirtualMemory(hProcess, NumberOfEntries, VirtualAddresses,
/// Flags): a hint; gala's memory is resident already.
#[unsafe(no_mangle)]
pub extern "system" fn PrefetchVirtualMemory(
    _process: Handle,
    entries: usize,
    addresses: *const c_void,
    flags: u32,
) -> Bool {
    if flags != 0 || (entries != 0 && addresses.is_null()) {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    TRUE
}

/// K32GetMappedFileNameW(hProcess, lpv, lpFilename, nSize): the NT path of
/// the file mapped at `lpv` (MemoryMappedFilenameInformation), truncated
/// to nSize characters; the length copied, 0 for memory that maps no file.
#[unsafe(no_mangle)]
pub extern "system" fn K32GetMappedFileNameW(
    process: Handle,
    address: *const c_void,
    name: *mut u16,
    size: u32,
) -> u32 {
    if name.is_null() || size == 0 {
        return fail_with(ERROR_INVALID_PARAMETER, 0);
    }
    // UNICODE_STRING then the characters.
    let mut buf = [0u64; 2 + 132];
    let mut ret = 0usize;
    // SAFETY: our buffer of the size given.
    let status = unsafe {
        NtQueryVirtualMemory(
            process as isize,
            address as usize,
            2,
            buf.as_mut_ptr().cast(),
            core::mem::size_of_val(&buf),
            &mut ret,
        )
    };
    if status != STATUS_SUCCESS {
        return fail(status, 0);
    }
    // SAFETY: the UNICODE_STRING the kernel wrote at the buffer's start.
    let us = unsafe { &*buf.as_ptr().cast::<UnicodeString>() };
    let length = usize::from(us.length) / 2;
    let text = us.buffer;
    let n = length.min(size as usize - 1);
    // SAFETY: the string the kernel wrote into `buf`; the caller's buffer.
    unsafe {
        core::ptr::copy_nonoverlapping(text, name, n);
        *name.add(n) = 0;
    }
    n as u32
}

// ---- Application restart (Windows Error Reporting's restart manager) ----

/// The registered restart command line and flags (one per process).
struct Restart {
    lock: core::sync::atomic::AtomicBool,
    state: core::cell::UnsafeCell<(usize, u32, [u16; RESTART_MAX_CMD_LINE])>,
}

// SAFETY: every access is under `lock`.
unsafe impl Sync for Restart {}

const RESTART_MAX_CMD_LINE: usize = 1024;

static RESTART: Restart = Restart {
    lock: core::sync::atomic::AtomicBool::new(false),
    state: core::cell::UnsafeCell::new((0, 0, [0; RESTART_MAX_CMD_LINE])),
};

fn with_restart<R>(f: impl FnOnce(&mut (usize, u32, [u16; RESTART_MAX_CMD_LINE])) -> R) -> R {
    use core::sync::atomic::Ordering;
    while RESTART.lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err()
    {
        core::hint::spin_loop();
    }
    // SAFETY: under the lock.
    let r = f(unsafe { &mut *RESTART.state.get() });
    RESTART.lock.store(false, Ordering::Release);
    r
}

/// RegisterApplicationRestart(command line, flags): the arguments to
/// restart the program with after a crash, hang, patch or reboot (the
/// RESTART_NO_* flags exclude cases). E_INVALIDARG for a command line of
/// RESTART_MAX_CMD_LINE characters or more, or unknown flags. gala keeps
/// the registration (GetApplicationRestartSettings reads it back) but
/// has no restart manager: nothing restarts the program yet.
#[unsafe(no_mangle)]
pub extern "system" fn RegisterApplicationRestart(command: *const u16, flags: u32) -> i32 {
    const E_INVALIDARG: i32 = 0x8007_0057_u32 as i32;
    if flags & !0xf != 0 {
        return E_INVALIDARG;
    }
    let mut n = 0;
    if !command.is_null() {
        // SAFETY: the caller's NUL-terminated command line.
        while unsafe { *command.add(n) } != 0 {
            n += 1;
            if n >= RESTART_MAX_CMD_LINE {
                return E_INVALIDARG;
            }
        }
    }
    with_restart(|state| {
        if n > 0 {
            // SAFETY: the caller's `n` characters.
            unsafe { core::ptr::copy_nonoverlapping(command, state.2.as_mut_ptr(), n) };
        }
        state.0 = n + 1; // registered (the stored length with the NUL)
        state.1 = flags;
        state.2[n] = 0;
    });
    0
}

#[unsafe(no_mangle)]
pub extern "system" fn UnregisterApplicationRestart() -> i32 {
    with_restart(|state| state.0 = 0);
    0
}

/// GetApplicationRestartSettings(process, buffer, *size, *flags): the
/// current process's registration; HRESULT_FROM_WIN32(ERROR_NOT_FOUND)
/// without one, HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) (and the
/// size needed) for a short buffer. Other processes: E_NOTIMPL, reported.
#[unsafe(no_mangle)]
pub extern "system" fn GetApplicationRestartSettings(
    process: Handle,
    buffer: *mut u16,
    size: *mut u32,
    flags: *mut u32,
) -> i32 {
    const E_INVALIDARG: i32 = 0x8007_0057_u32 as i32;
    const NOT_FOUND: i32 = 0x8007_0490_u32 as i32;
    const INSUFFICIENT_BUFFER: i32 = 0x8007_007a_u32 as i32;
    if size.is_null() {
        return E_INVALIDARG;
    }
    if process as isize != -1 && crate::process::GetProcessId(process) != GetCurrentProcessId() {
        unsupported(b"kernel32.dll!GetApplicationRestartSettings(another process)", 0);
        return 0x8000_4001_u32 as i32;
    }
    with_restart(|state| {
        if state.0 == 0 {
            return NOT_FOUND;
        }
        // SAFETY: the caller's outputs.
        unsafe {
            let room = *size as usize;
            *size = state.0 as u32;
            if !flags.is_null() {
                *flags = state.1;
            }
            if buffer.is_null() || room < state.0 {
                return INSUFFICIENT_BUFFER;
            }
            core::ptr::copy_nonoverlapping(state.2.as_ptr(), buffer, state.0);
        }
        0
    })
}

// ---- Process snapshots (processsnapshot.h: PssCaptureSnapshot and friends) ----
//
// A snapshot here holds the process's PSS_PROCESS_INFORMATION, captured
// from the kernel's process queries: the one class CPython reads (its
// os.getppid). Clones of the address space, handle and thread lists
// (the other PSS_CAPTURE flags) are not taken: those flags are recorded
// in the ledger and their query classes answer ERROR_NOT_FOUND.

/// sizeof(PSS_PROCESS_INFORMATION) on 64-bit Windows (x64, ARM64):
/// ExitStatus, PebBaseAddress, AffinityMask, BasePriority, ProcessId (28),
/// ParentProcessId (32), Flags, the four times (40..72), PriorityClass
/// (72), the VM counters (80..176), ExecuteFlags (176),
/// ImageFileName[MAX_PATH] (180).
#[cfg(target_pointer_width = "64")]
const PSS_PROCESS_INFORMATION_SIZE: usize = 704;
const PSS_QUERY_PROCESS_INFORMATION: u32 = 0;

/// PssCaptureSnapshot(ProcessHandle, CaptureFlags, ThreadContextFlags,
/// *SnapshotHandle): the process's information, now.
#[unsafe(no_mangle)]
pub extern "system" fn PssCaptureSnapshot(
    process: Handle,
    flags: u32,
    _context_flags: u32,
    snapshot: *mut Handle,
) -> u32 {
    #[cfg(target_pointer_width = "64")]
    {
        if snapshot.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        // PSS_CAPTURE_VA_CLONE and the other capture flags (handles,
        // threads, the address space) are not taken.
        if flags != 0 {
            unsupported(b"kernel32.dll!PssCaptureSnapshot(capture flags)", flags.into());
        }
        let mut info = [0u8; PSS_PROCESS_INFORMATION_SIZE];
        if let Err(e) = capture(process, &mut info) {
            return e;
        }
        let block =
            super::heap::HeapAlloc(super::heap::GetProcessHeap(), 0, info.len()).cast::<u8>();
        if block.is_null() {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        // SAFETY: a fresh block of the size; the caller's output.
        unsafe {
            core::ptr::copy_nonoverlapping(info.as_ptr(), block, info.len());
            *snapshot = block.cast();
        }
        0
    }
    #[cfg(not(target_pointer_width = "64"))]
    {
        let _ = (process, flags, snapshot);
        unsupported(b"kernel32.dll!PssCaptureSnapshot(32-bit)", 0);
        ERROR_NOT_SUPPORTED
    }
}

/// PSS_PROCESS_INFORMATION of `process` from ProcessBasicInformation,
/// ProcessTimes, ProcessVmCounters, its priority class and (for this
/// process) its image's path.
#[cfg(target_pointer_width = "64")]
fn capture(process: Handle, info: &mut [u8; PSS_PROCESS_INFORMATION_SIZE]) -> Result<(), u32> {
    let query = |class: u32, buf: &mut [u8]| -> Result<(), u32> {
        // SAFETY: our buffer of its size.
        let status = unsafe {
            NtQueryInformationProcess(
                process as isize,
                class,
                buf.as_mut_ptr(),
                buf.len() as u32,
                core::ptr::null_mut(),
            )
        };
        if status != STATUS_SUCCESS {
            // SAFETY: plain call.
            return Err(unsafe { RtlNtStatusToDosError(status) });
        }
        Ok(())
    };
    // PROCESS_BASIC_INFORMATION: ExitStatus, PebBaseAddress, AffinityMask,
    // BasePriority, UniqueProcessId, InheritedFromUniqueProcessId.
    let mut basic = [0u8; 48];
    query(0, &mut basic)?;
    let field =
        |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap_or([0; 8]));
    info[0..4].copy_from_slice(&basic[0..4]);
    info[8..16].copy_from_slice(&basic[8..16]);
    info[16..24].copy_from_slice(&basic[16..24]);
    info[24..28].copy_from_slice(&basic[24..28]);
    info[28..32].copy_from_slice(&(field(&basic, 32) as u32).to_le_bytes());
    info[32..36].copy_from_slice(&(field(&basic, 40) as u32).to_le_bytes());
    // KERNEL_USER_TIMES: CreateTime, ExitTime, KernelTime, UserTime.
    let mut times = [0u8; 32];
    if query(4, &mut times).is_ok() {
        info[40..72].copy_from_slice(&times);
    }
    info[72..76].copy_from_slice(&super::runtime::GetPriorityClass(process).to_le_bytes());
    // VM_COUNTERS_EX (96 bytes): PeakVirtualSize .. PrivateUsage, laid out
    // as PSS_PROCESS_INFORMATION has them from PeakVirtualSize on.
    let mut vm = [0u8; 96];
    if query(3, &mut vm).is_ok() {
        info[80..176].copy_from_slice(&vm);
    }
    if process == GetCurrentProcess()
        || super::process::GetProcessId(process) == GetCurrentProcessId()
    {
        let name = &mut info[180..180 + 520];
        let mut path = [0u16; 260];
        let n = super::process::GetModuleFileNameW(core::ptr::null_mut(), path.as_mut_ptr(), 260)
            as usize;
        for (i, c) in path[..n.min(259)].iter().enumerate() {
            name[2 * i..2 * i + 2].copy_from_slice(&c.to_le_bytes());
        }
    }
    Ok(())
}

/// PssQuerySnapshot(SnapshotHandle, InformationClass, Buffer,
/// BufferLength): PSS_QUERY_PROCESS_INFORMATION (the length must be the
/// structure's); other classes were not captured (ERROR_NOT_FOUND).
#[unsafe(no_mangle)]
pub extern "system" fn PssQuerySnapshot(
    snapshot: Handle,
    class: u32,
    buf: *mut u8,
    len: u32,
) -> u32 {
    #[cfg(target_pointer_width = "64")]
    {
        if snapshot.is_null() || buf.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        if class != PSS_QUERY_PROCESS_INFORMATION {
            unsupported(b"kernel32.dll!PssQuerySnapshot(class)", class.into());
            return ERROR_NOT_FOUND;
        }
        if len as usize != PSS_PROCESS_INFORMATION_SIZE {
            return ERROR_BAD_LENGTH;
        }
        // SAFETY: our snapshot block; the caller's buffer of `len` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(snapshot.cast::<u8>(), buf, PSS_PROCESS_INFORMATION_SIZE)
        };
        0
    }
    #[cfg(not(target_pointer_width = "64"))]
    {
        let _ = (
            snapshot,
            class,
            buf,
            len,
            ERROR_BAD_LENGTH,
            ERROR_NOT_FOUND,
            PSS_QUERY_PROCESS_INFORMATION,
        );
        ERROR_NOT_SUPPORTED
    }
}

/// PssFreeSnapshot(ProcessHandle, SnapshotHandle).
#[unsafe(no_mangle)]
pub extern "system" fn PssFreeSnapshot(_process: Handle, snapshot: Handle) -> u32 {
    if snapshot.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    super::heap::HeapFree(super::heap::GetProcessHeap(), 0, snapshot.cast());
    0
}
