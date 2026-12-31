//! What the C++ compiler's start-up code, linked into a program, calls of
//! kernel32: identity for its stack cookie, thread-local slots, critical
//! sections, and the exception functions it has for a process that fails.

use crate::misc::{ExitProcess, this_module};
use crate::nt::{parameter, peb};
use crate::*;
use core::arch::asm;
use core::ptr::null;
use core::sync::atomic::{AtomicI32, Ordering};

pub struct Startup {
    /// Slots of the TEB in use, by Tls- and FlsAlloc alike.
    slots: u64,
    /// FlsAlloc's callbacks.
    fibers: [Fiber; SLOTS],
    filter: usize,
}

type Fiber = Option<extern "system" fn(usize)>;
const SLOTS: usize = 64;
const NO_SLOT: u32 = u32::MAX;

impl Startup {
    pub const fn new() -> Self {
        Startup { slots: 0, fibers: [None; SLOTS], filter: 0 }
    }
}

fn startup() -> *mut Startup {
    // SAFETY: an address within the state.
    unsafe { &raw mut (*state()).startup }
}

/// A word of the thread's TEB.
fn teb(offset: usize) -> usize {
    let value;
    // SAFETY: the TEB is there as long as the thread.
    unsafe {
        asm!("mov {}, gs:[{}]", out(reg) value, in(reg) offset,
            options(nostack, readonly, preserves_flags));
    }
    value
}

// --- Identity, time, features -------------------------------------------------

#[unsafe(no_mangle)]
pub extern "system" fn GetCurrentProcessId() -> u32 {
    teb(0x40) as u32
}

#[unsafe(no_mangle)]
pub extern "system" fn GetCurrentThreadId() -> u32 {
    teb(0x48) as u32
}

const KUSER: *const u8 = 0x7ffe_0000 as *const u8;

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetSystemTimeAsFileTime(out: *mut u64) {
    // SAFETY: KUSER_SHARED_DATA.SystemTime; the caller's FILETIME, which is
    // aligned to four.
    unsafe {
        let high = || KUSER.add(0x18).cast::<u32>().read_volatile();
        loop {
            let before = high();
            let low = KUSER.add(0x14).cast::<u32>().read_volatile();
            if high() == before {
                return out.write_unaligned(u64::from(before) << 32 | u64::from(low));
            }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn IsProcessorFeaturePresent(feature: u32) -> Bool {
    // SAFETY: KUSER_SHARED_DATA.ProcessorFeatures, 64 of them.
    Bool::from(feature < 64 && unsafe { KUSER.add(0x274 + feature as usize).read() } != 0)
}

#[unsafe(no_mangle)]
pub extern "system" fn IsDebuggerPresent() -> Bool {
    // SAFETY: PEB.BeingDebugged.
    unsafe { peb().add(2).read().into() }
}

/// STARTUPINFOW from the process parameters.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetStartupInfoW(out: *mut u8) {
    // SAFETY: the caller's 104 bytes.
    unsafe {
        out.write_bytes(0, 104);
        out.cast::<u32>().write(104);
        out.add(16).cast::<usize>().write(parameter(0xc8)); // DesktopInfo
        out.add(24).cast::<usize>().write(parameter(0xb8)); // WindowTitle
        out.add(48).cast::<u32>().write(parameter(0x98)); // dwXCountChars
        out.add(52).cast::<u32>().write(parameter(0x9c));
        out.add(60).cast::<u32>().write(parameter(0xa4)); // dwFlags
        out.add(64).cast::<u16>().write(parameter::<u32>(0xa8) as u16);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitializeSListHead(head: *mut [u64; 2]) {
    // SAFETY: the caller's SLIST_HEADER.
    unsafe { head.write([0, 0]) };
}

/// The whole list, by SLIST_HEADER's public layout: the depth in the low 16
/// bits, the first entry in the second word. (One thread: nothing atomic.)
#[unsafe(no_mangle)]
pub unsafe extern "system" fn InterlockedFlushSList(head: *mut [u64; 2]) -> u64 {
    // SAFETY: the caller's SLIST_HEADER.
    unsafe {
        let first = (*head)[1] & !15;
        *head = [(*head)[0] & !0xffff, 0];
        first
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn TerminateProcess(process: Handle, status: u32) -> Bool {
    // SAFETY: ends the process.
    check(unsafe { nt::terminate_process(process, status) })
}

#[unsafe(no_mangle)]
pub extern "system" fn FreeLibrary(module: usize) -> Bool {
    if module == this_module() { TRUE } else { fail(ERROR_MOD_NOT_FOUND) }
}

/// What it gives is not the pointer: nobody should call it by mistake.
#[unsafe(no_mangle)]
pub extern "system" fn EncodePointer(p: usize) -> usize {
    (p ^ teb(0x30)).rotate_right(17)
}

#[unsafe(no_mangle)]
pub extern "system" fn DecodePointer(p: usize) -> usize {
    p.rotate_left(17) ^ teb(0x30)
}

// --- Thread-local slots -------------------------------------------------------

/// TEB.TlsSlots[slot].
fn slot(n: u32) -> *mut usize {
    (teb(0x30) + 0x1480 + 8 * n as usize) as *mut usize
}

#[unsafe(no_mangle)]
pub extern "system" fn TlsAlloc() -> u32 {
    // SAFETY: the state (a program has one thread: there is no
    // CreateThread); a slot of the TEB's.
    unsafe {
        let n = (*startup()).slots.trailing_ones();
        if n as usize == SLOTS {
            set_error(259); // ERROR_NO_MORE_ITEMS
            return NO_SLOT;
        }
        (*startup()).slots |= 1 << n;
        slot(n).write(0);
        n
    }
}

fn is_slot(n: u32) -> bool {
    // SAFETY: a plain word.
    let there = (n as usize) < SLOTS && unsafe { (*startup()).slots } >> n & 1 != 0;
    if !there {
        set_error(ERROR_INVALID_PARAMETER);
    }
    there
}

#[unsafe(no_mangle)]
pub extern "system" fn TlsGetValue(n: u32) -> usize {
    if !is_slot(n) {
        return 0;
    }
    set_error(0); // documented: a zero is no error then
    // SAFETY: a slot of the TEB's.
    unsafe { slot(n).read() }
}

#[unsafe(no_mangle)]
pub extern "system" fn TlsSetValue(n: u32, value: usize) -> Bool {
    if is_slot(n) {
        // SAFETY: a slot of the TEB's.
        unsafe { slot(n).write(value) };
        return TRUE;
    }
    FALSE
}

#[unsafe(no_mangle)]
pub extern "system" fn TlsFree(n: u32) -> Bool {
    if is_slot(n) {
        // SAFETY: a plain word.
        unsafe { (*startup()).slots &= !(1 << n) };
        return TRUE;
    }
    FALSE
}

#[unsafe(no_mangle)]
pub extern "system" fn FlsAlloc(callback: Fiber) -> u32 {
    let n = TlsAlloc();
    if n != NO_SLOT {
        // SAFETY: `n` is below SLOTS.
        unsafe { (*startup()).fibers[n as usize] = callback };
    }
    n
}

#[unsafe(no_mangle)]
pub extern "system" fn FlsGetValue(n: u32) -> usize {
    TlsGetValue(n)
}

#[unsafe(no_mangle)]
pub extern "system" fn FlsSetValue(n: u32, value: usize) -> Bool {
    TlsSetValue(n, value)
}

/// No thread becomes a fiber here: ConvertThreadToFiber is not there.
#[unsafe(no_mangle)]
pub extern "system" fn IsThreadAFiber() -> Bool {
    FALSE
}

/// The slot's callback gets its value, if it has one.
fn call_back(n: u32) {
    // SAFETY: a slot below SLOTS.
    unsafe {
        let value = slot(n).replace(0);
        if let Some(f) = (*startup()).fibers[n as usize]
            && value != 0
        {
            f(value);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn FlsFree(n: u32) -> Bool {
    if !is_slot(n) {
        return FALSE;
    }
    call_back(n);
    // SAFETY: a slot below SLOTS.
    unsafe { (*startup()).fibers[n as usize] = None };
    TlsFree(n)
}

/// At the process's end: every FLS slot that still has a value.
pub fn end_of_fibers() {
    // SAFETY: a plain word.
    let slots = unsafe { (*startup()).slots };
    (0..SLOTS as u32).filter(|n| slots >> n & 1 != 0).for_each(call_back);
}

// --- Critical sections ----------------------------------------------------------

/// RTL_CRITICAL_SECTION.
#[repr(C)]
pub struct Section {
    debug: usize,
    /// -1: free.
    lock: AtomicI32,
    recursion: i32,
    owner: usize,
    semaphore: usize,
    spins: usize,
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitializeCriticalSectionEx(
    section: *mut Section,
    spins: u32,
    _flags: u32,
) -> Bool {
    let lock = AtomicI32::new(-1);
    // SAFETY: the caller's section.
    unsafe {
        section.write(Section {
            debug: usize::MAX,
            lock,
            recursion: 0,
            owner: 0,
            semaphore: 0,
            spins: spins as usize & 0xff_ffff,
        });
    }
    TRUE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitializeCriticalSectionAndSpinCount(
    section: *mut Section,
    spins: u32,
) -> Bool {
    // SAFETY: the caller's section.
    unsafe { InitializeCriticalSectionEx(section, spins, 0) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitializeCriticalSection(section: *mut Section) {
    // SAFETY: the caller's section.
    unsafe { InitializeCriticalSectionEx(section, 0, 0) };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn TryEnterCriticalSection(section: *mut Section) -> Bool {
    let me = teb(0x48);
    // SAFETY: the caller's section; what is not atomic is the owner's.
    unsafe {
        let lock = &(*section).lock;
        if lock.compare_exchange(-1, 0, Ordering::Acquire, Ordering::Relaxed).is_err()
            && (&raw const (*section).owner).read_volatile() != me
        {
            return FALSE;
        }
        (*section).owner = me;
        (*section).recursion += 1;
    }
    TRUE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn EnterCriticalSection(section: *mut Section) {
    // SAFETY: the caller's section; an interval of a millisecond.
    unsafe {
        while TryEnterCriticalSection(section) == FALSE {
            nt::delay(0, &-10_000);
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn LeaveCriticalSection(section: *mut Section) {
    // SAFETY: the caller's section, which this thread is in.
    unsafe {
        (*section).recursion -= 1;
        if (*section).recursion == 0 {
            (*section).owner = 0;
            (*section).lock.store(-1, Ordering::Release);
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn DeleteCriticalSection(section: *mut Section) {
    // SAFETY: the caller's section, which nobody is in.
    unsafe { section.cast::<[u8; 40]>().write([0; 40]) };
}

// --- Exceptions -------------------------------------------------------------------
//
// No program here has handlers: the kernel ends it at an exception and says
// where. These are what the start-up code would call on its way to an end.

#[unsafe(no_mangle)]
pub extern "system" fn SetUnhandledExceptionFilter(filter: usize) -> usize {
    // SAFETY: a plain word.
    unsafe { core::mem::replace(&mut (*startup()).filter, filter) }
}

/// Nobody debugs and nobody is asked: the process may end
/// (EXCEPTION_EXECUTE_HANDLER).
#[unsafe(no_mangle)]
pub extern "system" fn UnhandledExceptionFilter(_: *const u8) -> i32 {
    1
}

/// An exception without a handler ends the process with its code.
#[unsafe(no_mangle)]
pub extern "system" fn RaiseException(code: u32, _: u32, _: u32, _: *const usize) -> ! {
    missing("kernel32.dll!RaiseException: handlers");
    ExitProcess(code)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn RtlUnwindEx(
    _frame: usize,
    _target: usize,
    record: *const u32,
    _value: usize,
    _context: *mut u8,
    _history: *mut u8,
) -> ! {
    missing("ntdll.dll!RtlUnwindEx");
    // SAFETY: the caller's EXCEPTION_RECORD, if any.
    ExitProcess(if record.is_null() { 0xc000_0027 } else { unsafe { record.read() } })
}

/// The function's unwind data: said to be a leaf's, which has none.
#[unsafe(no_mangle)]
pub extern "system" fn RtlLookupFunctionEntry(
    _pc: usize,
    _base: *mut usize,
    _history: *mut u8,
) -> *const u8 {
    missing("ntdll.dll!RtlLookupFunctionEntry");
    null()
}

#[unsafe(no_mangle)]
pub extern "system" fn RtlVirtualUnwind(
    _kind: u32,
    _base: usize,
    _pc: usize,
    _entry: *const u8,
    _context: *mut u8,
    _data: *mut usize,
    _frame: *mut usize,
    _pointers: *mut u8,
) -> *const u8 {
    missing("ntdll.dll!RtlVirtualUnwind");
    null()
}

/// The module `pc` is in: the program or this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RtlPcToFileHeader(pc: usize, out: *mut usize) -> usize {
    // SAFETY: the headers of the two images; the caller's output.
    unsafe {
        let program = peb().add(0x10).cast::<usize>().read();
        let within = |base: &usize| {
            let size = ((*base + (*base as *const u8).add(0x3c).cast::<u32>().read() as usize)
                as *const u8)
                .add(24 + 56)
                .cast::<u32>()
                .read();
            pc.wrapping_sub(*base) < size as usize
        };
        let base = [program, this_module()].into_iter().find(within).unwrap_or(0);
        if !out.is_null() {
            out.write(base);
        }
        base
    }
}

/// The caller's registers, by CONTEXT's public layout.
///
/// # Safety
/// `context` is a CONTEXT, aligned to 16.
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub unsafe extern "system" fn RtlCaptureContext(context: *mut u8) {
    core::arch::naked_asm!(
        "pushfq",
        "mov dword ptr [rcx + 0x30], 0x10000f", // CONTEXT_FULL | _SEGMENTS
        "stmxcsr [rcx + 0x34]",
        "mov [rcx + 0x38], cs",
        "mov [rcx + 0x3a], ds",
        "mov [rcx + 0x3c], es",
        "mov [rcx + 0x3e], fs",
        "mov [rcx + 0x40], gs",
        "mov [rcx + 0x42], ss",
        "mov [rcx + 0x78], rax",
        "mov [rcx + 0x80], rcx",
        "mov [rcx + 0x88], rdx",
        "mov [rcx + 0x90], rbx",
        "lea rax, [rsp + 16]", // before the call
        "mov [rcx + 0x98], rax",
        "mov [rcx + 0xa0], rbp",
        "mov [rcx + 0xa8], rsi",
        "mov [rcx + 0xb0], rdi",
        "mov [rcx + 0xb8], r8",
        "mov [rcx + 0xc0], r9",
        "mov [rcx + 0xc8], r10",
        "mov [rcx + 0xd0], r11",
        "mov [rcx + 0xd8], r12",
        "mov [rcx + 0xe0], r13",
        "mov [rcx + 0xe8], r14",
        "mov [rcx + 0xf0], r15",
        "mov rax, [rsp + 8]", // where it returns to
        "mov [rcx + 0xf8], rax",
        "fxsave [rcx + 0x100]",
        "mov rax, [rsp]", // the flags
        "mov [rcx + 0x44], eax",
        "mov rax, [rcx + 0x78]",
        "popfq",
        "ret",
    )
}
