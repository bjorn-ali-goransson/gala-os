//! kernel32 threads as the Go runtime uses them, with the results real
//! Windows gives: CreateThread (running at once, or CREATE_SUSPENDED until
//! ResumeThread), thread exit codes, TLS slots (TlsAlloc/TlsSetValue/
//! TlsGetValue, stored in the TEB's TlsSlots at +0x1480, zero in a new
//! thread), SuspendThread/ResumeThread counts, and redirecting a suspended
//! thread with GetThreadContext/SetThreadContext (how Go preempts
//! goroutines), and SetThreadPriority/GetThreadPriority (increments, the
//! saturated values, an invalid one), GetCurrentThreadStackLimits (the
//! reserved stack: TEB DeallocationStack to StackBase), Get/
//! SetPriorityClass, CreateRemoteThreadEx in this process with an ideal
//! processor and a group affinity in its attribute list (and the
//! mitigation policy attribute, 8 or 16 bytes, accepted); OpenThread of
//! another thread by its id (waited on through that handle; an unknown id
//! is ERROR_INVALID_PARAMETER); a CreateThread thread's
//! ThreadQuerySetWin32StartAddress is the start routine it was given;
//! SetThreadDescription's name is the thread's, read back by
//! NtQueryInformationThread(ThreadNameInformation) and GetThreadDescription;
//! QueueUserAPC2 as kernelbase hosts it (Office looks it up there): a
//! special user APC (flag 1) has run by the time the call that queued it
//! to the calling thread returns, while a normal one (flag 0) waits for
//! an alertable wait, flags beyond 1 are ERROR_INVALID_PARAMETER, a
//! handle that is not a thread's ERROR_INVALID_HANDLE and a thread that
//! has ended ERROR_GEN_FAILURE.
//! Prints `kernel32_thread_test: ok` or
//! exits with the number of the failing check.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};

type Bool = i32;
type Handle = *mut c_void;
type StartRoutine = extern "system" fn(*mut c_void) -> u32;

#[link(name = "kernelbase", kind = "raw-dylib")]
unsafe extern "system" {
    fn QueueUserAPC2(
        routine: extern "system" fn(usize),
        thread: Handle,
        data: usize,
        flags: u32,
    ) -> Bool;
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetCurrentThread() -> Handle;
    fn SetThreadDescription(h: Handle, text: *const u16) -> i32;
    fn GetThreadDescription(h: Handle, text: *mut *mut u16) -> i32;
    fn LocalFree(p: *mut c_void) -> *mut c_void;
    fn SetThreadPriority(h: Handle, priority: i32) -> Bool;
    fn GetThreadPriority(h: Handle) -> i32;
    fn GetLastError() -> u32;
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn CreateThread(
        attrs: *mut c_void,
        stack: usize,
        start: StartRoutine,
        param: *mut c_void,
        flags: u32,
        id: *mut u32,
    ) -> Handle;
    fn ExitThread(code: u32) -> !;
    fn GetHandleInformation(h: Handle, flags: *mut u32) -> Bool;
    fn GetExitCodeThread(h: Handle, code: *mut u32) -> Bool;
    fn GetCurrentThreadId() -> u32;
    fn SuspendThread(h: Handle) -> u32;
    fn ResumeThread(h: Handle) -> u32;
    fn GetThreadContext(h: Handle, context: *mut Context) -> Bool;
    fn SetThreadContext(h: Handle, context: *const Context) -> Bool;
    fn TlsAlloc() -> u32;
    fn TlsGetValue(index: u32) -> *mut c_void;
    fn TlsSetValue(index: u32, value: *mut c_void) -> Bool;
    fn TlsFree(index: u32) -> Bool;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn CloseHandle(h: Handle) -> Bool;
    fn Sleep(ms: u32);
    fn ExitProcess(code: u32) -> !;
    fn EncodePointer(p: *mut c_void) -> *mut c_void;
    fn DecodePointer(p: *mut c_void) -> *mut c_void;
    fn IsDebuggerPresent() -> Bool;
    fn IsProcessorFeaturePresent(feature: u32) -> Bool;
    fn GetCurrentProcessorNumber() -> u32;
    fn CreateEventW(attrs: *mut c_void, manual: Bool, signaled: Bool, name: *const u16) -> Handle;
    fn SleepEx(ms: u32, alertable: Bool) -> u32;
    fn FlushProcessWriteBuffers();
    fn IsThreadAFiber() -> Bool;
    fn GetCurrentThreadStackLimits(low: *mut usize, high: *mut usize);
    fn GetCurrentProcess() -> Handle;
    fn InitializeProcThreadAttributeList(
        list: *mut u8,
        count: u32,
        flags: u32,
        size: *mut usize,
    ) -> Bool;
    fn UpdateProcThreadAttribute(
        list: *mut u8,
        flags: u32,
        attribute: usize,
        value: *const c_void,
        size: usize,
        previous: *mut c_void,
        return_size: *mut usize,
    ) -> Bool;
    fn DeleteProcThreadAttributeList(list: *mut u8);
    fn CreateRemoteThreadEx(
        process: Handle,
        attributes: *mut c_void,
        stack: usize,
        start: StartRoutine,
        param: *mut c_void,
        flags: u32,
        list: *mut u8,
        thread_id: *mut u32,
    ) -> Handle;
    fn GetPriorityClass(process: Handle) -> u32;
    fn SetPriorityClass(process: Handle, class: u32) -> Bool;
    fn GetThreadTimes(
        h: Handle,
        creation: *mut u64,
        exit: *mut u64,
        kernel: *mut u64,
        user: *mut u64,
    ) -> Bool;
    fn OpenThread(access: u32, inherit: Bool, id: u32) -> Handle;
    fn GetThreadId(h: Handle) -> u32;
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtQueryInformationThread(
        h: Handle,
        class: u32,
        buf: *mut u8,
        len: u32,
        ret: *mut u32,
    ) -> i32;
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

/// CONTEXT (x64), 16-byte aligned as the API requires.
#[cfg(target_arch = "x86_64")]
#[repr(C, align(16))]
struct Context {
    home: [u64; 6],
    context_flags: u32,
    mx_csr: u32,
    segs: [u16; 6],
    eflags: u32,
    dr: [u64; 6],
    /// Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi, R8..R15.
    gpr: [u64; 16],
    rip: u64,
    rest: [u8; 0x4d0 - 0x100],
}

#[cfg(target_arch = "x86_64")]
impl Context {
    fn pc(&self) -> u64 {
        self.rip
    }
    fn sp(&self) -> u64 {
        self.gpr[4]
    }
    /// Resumes at `f` as if called there: x64's rsp % 16 == 8 at entry.
    fn redirect(&mut self, f: u64) {
        self.rip = f;
        self.gpr[4] = (self.gpr[4] & !0xf) - 8;
    }
}

/// CONTEXT (ARM64): flags, Cpsr, X0-X28, Fp, Lr, Sp, Pc, then the
/// floating-point and debug parts (0x390 bytes).
#[cfg(target_arch = "aarch64")]
#[repr(C, align(16))]
struct Context {
    context_flags: u32,
    cpsr: u32,
    x: [u64; 31],
    sp: u64,
    pc: u64,
    rest: [u8; 0x390 - 0x110],
}

#[cfg(target_arch = "aarch64")]
impl Context {
    fn pc(&self) -> u64 {
        self.pc
    }
    fn sp(&self) -> u64 {
        self.sp
    }
    /// Resumes at `f` as if called there: sp 16-byte aligned.
    fn redirect(&mut self, f: u64) {
        self.pc = f;
        self.sp &= !0xf;
    }
}

/// CONTEXT_CONTROL | CONTEXT_INTEGER, with the architecture's flag.
#[cfg(target_arch = "x86_64")]
const CONTEXT_CONTROL_INTEGER: u32 = 0x10_0003;
#[cfg(target_arch = "aarch64")]
const CONTEXT_CONTROL_INTEGER: u32 = 0x40_0003;
const CREATE_SUSPENDED: u32 = 4;
const TLS_OUT_OF_INDEXES: u32 = 0xffff_ffff;
const INFINITE: u32 = 0xffff_ffff;
const STILL_ACTIVE: u32 = 259;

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
        out(b"kernel32_thread_test: check ");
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
}

static RESULT: AtomicU64 = AtomicU64::new(0);
static THREAD_ID: AtomicU64 = AtomicU64::new(0);
static TLS_SEEN: AtomicU64 = AtomicU64::new(u64::MAX);
static TLS_INDEX: AtomicU64 = AtomicU64::new(0);
static SPINS: AtomicU64 = AtomicU64::new(0);
static REDIRECTED: AtomicU64 = AtomicU64::new(0);

extern "system" fn worker(param: *mut c_void) -> u32 {
    // SAFETY: plain kernel32 calls.
    unsafe {
        THREAD_ID.store(GetCurrentThreadId().into(), Ordering::SeqCst);
        TLS_SEEN
            .store(TlsGetValue(TLS_INDEX.load(Ordering::SeqCst) as u32) as u64, Ordering::SeqCst);
    }
    RESULT.store(param as u64 * 6, Ordering::SeqCst);
    99
}

extern "system" fn spinner(_: *mut c_void) -> u32 {
    loop {
        SPINS.fetch_add(1, Ordering::SeqCst);
        core::hint::spin_loop();
    }
}

/// Where the suspended spinner is sent with SetThreadContext.
extern "C" fn redirected() -> ! {
    REDIRECTED.store(1, Ordering::SeqCst);
    // SAFETY: ends this thread.
    unsafe { ExitThread(5) }
}

/// The small thread functions the C runtime and the JVM import.
fn misc(c: &mut Checks) -> Result<(), u32> {
    // SAFETY: plain kernel32 calls.
    unsafe {
        let p = 0x1234_5678_9abc_usize as *mut c_void;
        c.eq(DecodePointer(EncodePointer(p)) as u64, p as u64)?;
        c.eq(DecodePointer(EncodePointer(core::ptr::null_mut())) as u64, 0)?;
        c.eq(IsDebuggerPresent() as u64, 0)?;
        #[cfg(target_arch = "x86_64")]
        {
            c.ok(IsProcessorFeaturePresent(10) != 0, 0)?; // PF_XMMI64 (SSE2)
            c.ok(IsProcessorFeaturePresent(8) != 0, 0)?; // PF_RDTSC
        }
        #[cfg(target_arch = "aarch64")]
        {
            c.ok(IsProcessorFeaturePresent(19) != 0, 0)?; // PF_ARM_NEON
            c.ok(IsProcessorFeaturePresent(29) != 0, 0)?; // PF_ARM_V8
            c.eq(IsProcessorFeaturePresent(10) as u64, 0)?; // no SSE2
        }
        c.eq(IsProcessorFeaturePresent(1000) as u64, 0)?;
        c.ok(GetCurrentProcessorNumber() < 64, GetCurrentProcessorNumber().into())?;
        FlushProcessWriteBuffers();
        c.eq(IsThreadAFiber() as u64, 0)?;
        // The whole stack the system reserved: from the TEB's
        // DeallocationStack (+0x1478) to its StackBase (+0x8), around
        // the current stack pointer.
        let (mut low, mut high) = (0usize, 0usize);
        GetCurrentThreadStackLimits(&mut low, &mut high);
        let (base, deallocation) = (teb_field(0x8), teb_field(0x1478));
        let sp: usize;
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack));
        c.eq(high as u64, base as u64)?;
        c.ok(deallocation != 0, 0)?;
        c.eq(low as u64, deallocation as u64)?;
        c.ok(low < sp && sp < high, sp as u64)?;
        // Process priority classes: NORMAL to start with; set and read
        // back. A value that is no single class: Windows ignores the bits
        // that are no class and the lowest class among the rest wins, IDLE
        // first (0x12345, 0xffffffff, 0x60, 0x4040 are IDLE; 0x4080 is
        // BELOW_NORMAL, 0x8020 NORMAL, 0x8080 ABOVE_NORMAL); one with no
        // class bit (0, 1, 0x10000) is ERROR_INVALID_PARAMETER.
        const NORMAL: u32 = 0x20;
        const BELOW_NORMAL: u32 = 0x4000;
        let me = GetCurrentProcess();
        c.eq(GetPriorityClass(me).into(), NORMAL.into())?;
        c.eq(SetPriorityClass(me, BELOW_NORMAL) as u64, 1)?;
        c.eq(GetPriorityClass(me).into(), BELOW_NORMAL.into())?;
        c.eq(SetPriorityClass(me, NORMAL) as u64, 1)?;
        c.eq(GetPriorityClass(me).into(), NORMAL.into())?;
        const IDLE: u32 = 0x40;
        for odd in [0x12345, 0xffff_ffff, 0x60, 0x4040] {
            c.eq(SetPriorityClass(me, odd) as u64, 1)?;
            c.eq(GetPriorityClass(me).into(), IDLE.into())?;
        }
        for (pair, class) in [(0x4080, BELOW_NORMAL), (0x8020, NORMAL), (0x8080, 0x8000)] {
            c.eq(SetPriorityClass(me, pair) as u64, 1)?;
            c.eq(GetPriorityClass(me).into(), class.into())?;
        }
        for none in [0, 1, 0x1_0000] {
            c.eq(SetPriorityClass(me, none) as u64, 0)?;
            c.eq(GetLastError().into(), 87)?;
        }
        c.eq(SetPriorityClass(me, NORMAL) as u64, 1)?;
        // Times: a creation time (100 ns since 1601), no exit time yet.
        let (mut creation, mut exit, mut kernel, mut user) = (0, 1, 0, 0);
        c.ok(
            GetThreadTimes(GetCurrentThread(), &mut creation, &mut exit, &mut kernel, &mut user)
                != 0,
            GetLastError().into(),
        )?;
        c.ok(creation > 0x01d0_0000_0000_0000, creation)?; // after 2014
        c.eq(exit, 0)?;
        // OpenThread of this thread: a real handle naming it.
        let me = GetCurrentThreadId();
        let h = OpenThread(0x0040, 0, me); // THREAD_QUERY_INFORMATION
        c.ok(!h.is_null(), GetLastError().into())?;
        c.eq(GetThreadId(h).into(), me.into())?;
        c.ok(CloseHandle(h) != 0, 0)?;
        // OpenThread of another thread (Crashpad's handler opens its
        // client's): the thread's own object, waited on, its exit code;
        // a thread id that does not exist is ERROR_INVALID_PARAMETER.
        let mut tid = 0u32;
        let t = CreateThread(core::ptr::null_mut(), 0, worker, 3 as *mut c_void, 4, &mut tid);
        c.ok(!t.is_null() && tid != 0, GetLastError().into())?; // CREATE_SUSPENDED
        let other = OpenThread(0x0010_0000 | 0x0040 | 0x0002, 0, tid); // SYNCHRONIZE, QUERY, SUSPEND_RESUME
        c.ok(!other.is_null(), GetLastError().into())?;
        c.eq(GetThreadId(other).into(), tid.into())?;
        // ThreadQuerySetWin32StartAddress (9): the start routine given to
        // CreateThread (not kernel32's thunk).
        let mut start = 0usize;
        let st = NtQueryInformationThread(t, 9, (&raw mut start).cast(), 8, core::ptr::null_mut());
        c.eq(st as u64, 0)?;
        c.eq(start as u64, worker as *const () as u64)?;
        // ThreadNameInformation (38): SetThreadDescription's name, as a
        // UNICODE_STRING followed by its characters.
        let name: [u16; 11] = [
            b'g' as u16,
            b'a' as u16,
            b'l' as u16,
            b'a' as u16,
            b' ' as u16,
            b'w' as u16,
            b'o' as u16,
            b'r' as u16,
            b'k' as u16,
            b'e' as u16,
            0,
        ];
        // HRESULT_FROM_NT(STATUS_SUCCESS), not S_OK (Windows 11 25H2).
        c.eq(SetThreadDescription(t, name.as_ptr()) as u64, 0x1000_0000)?;
        let mut info = [0u64; 16];
        let mut ret = 0u32;
        let st = NtQueryInformationThread(t, 38, info.as_mut_ptr().cast(), 128, &mut ret);
        c.eq(st as u64, 0)?;
        let length = (info[0] & 0xffff) as usize; // UNICODE_STRING.Length, bytes
        c.eq(length as u64, 20)?;
        let text = core::slice::from_raw_parts(info[1] as *const u16, length / 2);
        c.ok(text == &name[..10], u64::from(text.first().copied().unwrap_or(0)))?;
        let mut back: *mut u16 = core::ptr::null_mut();
        c.eq(GetThreadDescription(t, &mut back) as u64, 0x1000_0000)?; // as SetThreadDescription
        c.ok(!back.is_null() && core::slice::from_raw_parts(back, 11) == &name[..], 0)?;
        LocalFree(back.cast());
        c.ok(ResumeThread(other) == 1, 0)?;
        c.eq(WaitForSingleObject(other, 10_000).into(), 0)?;
        let mut code = 0;
        c.ok(GetExitCodeThread(other, &mut code) != 0 && code == 99, code.into())?;
        CloseHandle(other);
        CloseHandle(t);
        let none = OpenThread(0x0040, 0, 0x7fff_fff0);
        c.ok(none.is_null(), 0)?;
        c.eq(GetLastError().into(), 87)?;
    }
    Ok(())
}

/// What QueueUserAPC2's routine recorded: how often it ran and its data.
static APC2_RUNS: AtomicU64 = AtomicU64::new(0);
static APC2_DATA: AtomicU64 = AtomicU64::new(0);

/// A PAPCFUNC: QueueUserAPC2 passes the data alone.
extern "system" fn apc2(data: usize) {
    APC2_RUNS.fetch_add(1, Ordering::SeqCst);
    APC2_DATA.store(data as u64, Ordering::SeqCst);
}

/// A thread that ends at once, for the APC that finds it gone.
extern "system" fn exiting(_: *mut c_void) -> u32 {
    0
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    misc(&mut c)?;
    // SAFETY: documented kernel32 calls with valid arguments.
    unsafe {
        // TLS: an index, a slot in this thread's TEB.
        let index = TlsAlloc();
        c.ok(index != TLS_OUT_OF_INDEXES && index < 64, index.into())?;
        TLS_INDEX.store(index.into(), Ordering::SeqCst);
        c.eq(TlsGetValue(index) as u64, 0)?;
        c.ok(TlsSetValue(index, 0x1234 as *mut c_void) != 0, 0)?;
        c.eq(TlsGetValue(index) as u64, 0x1234)?;
        let slot = teb_field(0x1480 + 8 * index as usize) as u64;
        c.eq(slot, 0x1234)?;

        // SECURITY_ATTRIBUTES { nLength, lpSecurityDescriptor,
        // bInheritHandle }: an inheritable handle (Cygwin starts its
        // threads with one).
        let mut sa = [24usize, 0, 1];
        let mut inh_tid = 0;
        let inh =
            CreateThread(sa.as_mut_ptr().cast(), 0, worker, 7 as *mut c_void, 0, &mut inh_tid);
        c.ok(!inh.is_null() && inh_tid != 0, inh_tid.into())?;
        let mut flags = 0;
        c.ok(GetHandleInformation(inh, &mut flags) != 0 && flags & 1 != 0, flags.into())?;
        c.eq(WaitForSingleObject(inh, 10_000).into(), 0)?;
        CloseHandle(inh);

        // A thread that runs at once.
        let mut tid = 0;
        let h = CreateThread(core::ptr::null_mut(), 0, worker, 7 as *mut c_void, 0, &mut tid);
        c.ok(!h.is_null() && tid != 0, tid.into())?;
        c.eq(WaitForSingleObject(h, INFINITE).into(), 0)?;
        c.eq(RESULT.load(Ordering::SeqCst), 42)?;
        c.eq(THREAD_ID.load(Ordering::SeqCst), tid.into())?;
        c.eq(TLS_SEEN.load(Ordering::SeqCst), 0)?; // a new thread's slots are zero
        let mut code = 0;
        c.ok(GetExitCodeThread(h, &mut code) != 0, 0)?;
        c.eq(code.into(), 99)?;
        CloseHandle(h);

        // CreateRemoteThreadEx in this process with an attribute list (an
        // ideal processor and a group affinity), as SQL Server starts its
        // workers.
        let mut size = 0;
        InitializeProcThreadAttributeList(core::ptr::null_mut(), 2, 0, &mut size);
        let mut list = [0u8; 512];
        c.ok(size <= list.len(), size as u64)?;
        c.ok(InitializeProcThreadAttributeList(list.as_mut_ptr(), 2, 0, &mut size) != 0, 0)?;
        let ideal: [u8; 4] = [0, 0, 0, 0]; // PROCESSOR_NUMBER: group 0, number 0
        // A wrong size: ERROR_BAD_LENGTH.
        let r = UpdateProcThreadAttribute(
            list.as_mut_ptr(),
            0,
            0x30005,
            ideal.as_ptr().cast(),
            2,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        c.eq(r as u64, 0)?;
        c.eq(GetLastError().into(), 24)?;
        let r = UpdateProcThreadAttribute(
            list.as_mut_ptr(),
            0,
            0x30005,
            ideal.as_ptr().cast(),
            4,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        c.ok(r != 0, GetLastError().into())?;
        let affinity: [u64; 2] = [1, 0]; // GROUP_AFFINITY: processor 0, group 0
        let r = UpdateProcThreadAttribute(
            list.as_mut_ptr(),
            0,
            0x30003,
            affinity.as_ptr().cast(),
            16,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        c.ok(r != 0, GetLastError().into())?;
        // PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY (Chromium sets it for its
        // child processes): a DWORD64 or two (or a DWORD); another size
        // fails.
        let mut size = 0;
        InitializeProcThreadAttributeList(core::ptr::null_mut(), 1, 0, &mut size);
        let mut list2 = [0u8; 512];
        c.ok(size <= list2.len(), size as u64)?;
        c.ok(InitializeProcThreadAttributeList(list2.as_mut_ptr(), 1, 0, &mut size) != 0, 0)?;
        let policy: [u64; 2] = [0, 1 << 28]; // CET user shadow stacks always off
        for (len, ok) in [(12usize, false), (16, true)] {
            let r = UpdateProcThreadAttribute(
                list2.as_mut_ptr(),
                0,
                0x20007,
                policy.as_ptr().cast(),
                len,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            );
            c.ok((r != 0) == ok, GetLastError().into())?;
        }
        RESULT.store(0, Ordering::SeqCst);
        let mut tid = 0;
        let h = CreateRemoteThreadEx(
            GetCurrentProcess(),
            core::ptr::null_mut(),
            0,
            worker,
            3 as *mut c_void,
            0,
            list.as_mut_ptr(),
            &mut tid,
        );
        c.ok(!h.is_null() && tid != 0, GetLastError().into())?;
        c.eq(WaitForSingleObject(h, INFINITE).into(), 0)?;
        c.eq(RESULT.load(Ordering::SeqCst), 18)?;
        c.eq(THREAD_ID.load(Ordering::SeqCst), tid.into())?;
        CloseHandle(h);
        DeleteProcThreadAttributeList(list.as_mut_ptr());

        // CREATE_SUSPENDED: nothing runs until ResumeThread.
        RESULT.store(0, Ordering::SeqCst);
        let h = CreateThread(
            core::ptr::null_mut(),
            0,
            worker,
            2 as *mut c_void,
            CREATE_SUSPENDED,
            &mut tid,
        );
        c.ok(!h.is_null(), 0)?;
        Sleep(50);
        c.eq(RESULT.load(Ordering::SeqCst), 0)?;
        c.ok(GetExitCodeThread(h, &mut code) != 0 && code == STILL_ACTIVE, code.into())?;
        c.eq(ResumeThread(h).into(), 1)?;
        c.eq(WaitForSingleObject(h, INFINITE).into(), 0)?;
        c.eq(RESULT.load(Ordering::SeqCst), 12)?;
        CloseHandle(h);

        // Suspend a running thread, read and change its registers.
        let h = CreateThread(core::ptr::null_mut(), 0, spinner, core::ptr::null_mut(), 0, &mut tid);
        // (Checked before waiting for it: with failures injected, a thread
        // that was never created would be waited for for ever.)
        c.ok(!h.is_null(), 0)?;
        while SPINS.load(Ordering::SeqCst) < 1000 {
            Sleep(1);
        }
        c.eq(SuspendThread(h).into(), 0)?;
        c.eq(SuspendThread(h).into(), 1)?;
        c.eq(ResumeThread(h).into(), 2)?;
        // SuspendThread is asynchronous (the thread may run on another CPU
        // for a moment); GetThreadContext returns once it has stopped, so
        // read the counter after it, as the Win32 documentation advises.
        let mut ctx: Context = core::mem::zeroed();
        ctx.context_flags = CONTEXT_CONTROL_INTEGER;
        c.ok(GetThreadContext(h, &mut ctx) != 0, 0)?;
        let spins = SPINS.load(Ordering::SeqCst);
        Sleep(20);
        c.eq(SPINS.load(Ordering::SeqCst), spins)?; // still suspended (count 1)
        c.ok(GetThreadContext(h, &mut ctx) != 0, 0)?;
        c.ok(ctx.pc() != 0 && ctx.sp() != 0, ctx.pc())?;
        ctx.redirect(redirected as *const () as u64);
        c.ok(SetThreadContext(h, &ctx) != 0, 0)?;
        c.eq(ResumeThread(h).into(), 1)?;
        c.eq(WaitForSingleObject(h, 5000).into(), 0)?;
        c.eq(REDIRECTED.load(Ordering::SeqCst), 1)?;
        c.ok(GetExitCodeThread(h, &mut code) != 0 && code == 5, code.into())?;
        CloseHandle(h);
        c.ok(TlsFree(index) != 0, 0)?;
    }
    // QueueUserAPC2, which kernelbase hosts (Office looks it up there).
    // SAFETY: documented calls; the routine and handles are ours.
    unsafe {
        let me = GetCurrentThread();
        // A special APC runs on the way back to user mode: queued to this
        // thread, it has run when the call returns.
        c.ok(QueueUserAPC2(apc2, me, 0x40, 1) != 0, GetLastError().into())?;
        c.eq(APC2_RUNS.load(Ordering::SeqCst), 1)?;
        c.eq(APC2_DATA.load(Ordering::SeqCst), 0x40)?;
        // A normal one waits for an alertable wait, which reports it with
        // WAIT_IO_COMPLETION.
        c.ok(QueueUserAPC2(apc2, me, 0x41, 0) != 0, GetLastError().into())?;
        c.eq(APC2_RUNS.load(Ordering::SeqCst), 1)?;
        c.eq(SleepEx(10, 1).into(), 0xc0)?; // WAIT_IO_COMPLETION
        c.eq(APC2_RUNS.load(Ordering::SeqCst), 2)?;
        c.eq(APC2_DATA.load(Ordering::SeqCst), 0x41)?;
        // The flags Windows has no meaning for.
        c.ok(QueueUserAPC2(apc2, me, 0x42, 2) == 0, 0)?;
        c.eq(GetLastError().into(), 87)?; // ERROR_INVALID_PARAMETER
        // A handle that is not a thread's, and a thread that has ended.
        let event = CreateEventW(core::ptr::null_mut(), 0, 0, core::ptr::null());
        c.ok(!event.is_null(), GetLastError().into())?;
        c.ok(QueueUserAPC2(apc2, event, 0x43, 0) == 0, 0)?;
        c.eq(GetLastError().into(), 6)?; // ERROR_INVALID_HANDLE
        c.ok(CloseHandle(event) != 0, GetLastError().into())?;
        let mut id = 0u32;
        let done =
            CreateThread(core::ptr::null_mut(), 0, exiting, core::ptr::null_mut(), 0, &raw mut id);
        c.ok(!done.is_null(), GetLastError().into())?;
        c.eq(WaitForSingleObject(done, 5000).into(), 0)?;
        c.ok(QueueUserAPC2(apc2, done, 0x44, 0) == 0, 0)?;
        c.eq(GetLastError().into(), 31)?; // ERROR_GEN_FAILURE
        c.ok(CloseHandle(done) != 0, GetLastError().into())?;
        c.eq(APC2_RUNS.load(Ordering::SeqCst), 2)?;
    }

    // Priorities, relative to the process's class (normal).
    // SAFETY: documented kernel32 calls on our own thread.
    unsafe {
        let me = GetCurrentThread();
        c.eq(GetThreadPriority(me) as u64, 0)?;
        c.ok(SetThreadPriority(me, 1) != 0, GetLastError().into())?; // ABOVE_NORMAL
        c.eq(GetThreadPriority(me) as u64, 1)?;
        c.ok(SetThreadPriority(me, -2) != 0, GetLastError().into())?; // LOWEST
        c.eq(GetThreadPriority(me) as i64 as u64, -2i64 as u64)?;
        c.ok(SetThreadPriority(me, 15) != 0, GetLastError().into())?; // TIME_CRITICAL
        c.eq(GetThreadPriority(me) as u64, 15)?;
        c.ok(SetThreadPriority(me, -15) != 0, GetLastError().into())?; // IDLE
        c.eq(GetThreadPriority(me) as i64 as u64, -15i64 as u64)?;
        c.ok(SetThreadPriority(me, 7) == 0, 0)?;
        c.eq(GetLastError().into(), 87)?; // ERROR_INVALID_PARAMETER
        c.ok(SetThreadPriority(me, 0) != 0, GetLastError().into())?;
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            out(b"kernel32_thread_test: ok\r\n");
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

/// A pointer-sized field of the current thread's TEB (x64: `gs:[offset]`;
/// ARM64: x18 is the TEB).
fn teb_field(offset: usize) -> usize {
    let v: usize;
    // SAFETY: the TEB is mapped for the thread's life; `offset` is one of
    // its pointer-sized fields.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, gs:[{}]", out(reg) v, in(reg) offset, options(nostack, readonly))
    };
    // SAFETY: as above (x18 holds the TEB on ARM64 Windows).
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("ldr {}, [x18, {}]", out(reg) v, in(reg) offset, options(nostack, readonly))
    };
    v
}
