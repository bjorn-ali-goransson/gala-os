//! Windows' ABI on the architecture gala runs on: the part of the NT layer
//! that is written in terms of the processor's registers and Windows'
//! records for them (x64: `x64`, the CONTEXT record, where a system call's
//! arguments are, how threads start and exceptions and APCs are
//! delivered). The rest of the NT layer uses only what this module and
//! `platform`'s architecture-neutral accessors (`UserRegs::ip`,
//! `SyscallFrame::number`, ...) give it; on another architecture this
//! module is its own (aarch64: a stub that compiles, so that the kernel's
//! aarch64 check finds x64 assumptions elsewhere in `nt/`).

/// gala's ntdll's record of how the search for a handler went, as
/// `GalaUnhandledException` passes it: the frames it walked, the
/// function each frame is in, and then ten u32s, the same layout
/// whatever the word size. None when the
/// pointer is null or unreadable: a report without the lines says
/// nothing instead of guessing (`Walk` in user/testntdll and in
/// `nt::crashreport`, which this fills).
pub(in crate::nt) fn walk_of(
    call: &mut super::syscalls::Call<'_>,
    at: u64,
) -> Option<crate::nt::crashreport::Walk> {
    use crate::nt::crashreport::{WALK_FRAMES, Walk};
    if at == 0 {
        return None;
    }
    let mut bytes = [0u8; WALK_FRAMES * 16 + 40];
    call.process.read(at, &mut bytes).ok()?;
    let mut walk = Walk::default();
    let slot = |i: usize| u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]));
    for (i, ip) in walk.ips.iter_mut().enumerate() {
        *ip = slot(i);
    }
    for (i, entry) in walk.entries.iter_mut().enumerate() {
        *entry = slot(WALK_FRAMES + i);
    }
    let word = |i: usize| {
        let at = WALK_FRAMES * 16 + i * 4;
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap_or([0; 4]))
    };
    walk.frames = word(0);
    walk.handlers = word(1);
    walk.no_entry = word(2);
    walk.kept = word(3).min(WALK_FRAMES as u32);
    walk.no_data = word(4);
    walk.asked = word(5);
    walk.ended = word(6);
    walk.vectored = word(7);
    walk.continued = word(8);
    walk.filter = word(9);
    Some(walk)
}

/// Where a system call argument is: in a register (its value) or on the
/// user stack (the address to read it from).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgSlot {
    Value(u64),
    Stack(u64),
}

/// The ABI a process's code runs under, fixed at its creation from its
/// image's machine: the architecture's own (`Native`), or on the aarch64
/// kernel x64's, whose code the x86-64 interpreter runs (`X64`: ROADMAP XT,
/// ARCHITECTURE "x64 programs on ARM64"), as Windows on ARM runs an x64
/// program beside ARM64 ones.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Guest {
    #[default]
    Native,
    #[cfg(emulates_x64)]
    X64,
}

impl Guest {
    /// The ABI an image of PE machine `machine` runs under here (an image
    /// this kernel does not run at all is refused before: `runs_machine`).
    /// On the aarch64 kernel an x86 (WOW64) process's is x64's too: the
    /// kernel only ever sees its 64-bit side, wow64.dll, whose 32-bit
    /// code the interpreter runs as well (ARCHITECTURE "x86 programs on
    /// ARM64").
    pub fn of_machine(machine: u16) -> Guest {
        #[cfg(emulates_x64)]
        if machine == crate::nt::pe::IMAGE_FILE_MACHINE_AMD64
            || machine == crate::nt::pe::IMAGE_FILE_MACHINE_I386
        {
            return Guest::X64;
        }
        let _ = machine;
        Guest::Native
    }

    /// Its name in logs and events ("machine").
    pub fn name(self) -> &'static str {
        match self {
            Guest::Native if cfg!(target_arch = "aarch64") => "arm64",
            Guest::Native => "x64",
            #[cfg(emulates_x64)]
            Guest::X64 => "x64",
        }
    }
}

// The architecture's own ABI: x64's where the guest is x86-64 (the x86-64
// kernel, gala-um, the browser), ARM64's on the aarch64 kernel, which also
// builds x64's for its x64 processes (over `arch::x64_frames`, `x64::host`).
#[cfg(guest_x64)]
mod x64;
#[cfg(guest_x64)]
use x64 as native;

#[cfg(target_arch = "aarch64")]
mod arm64;
#[cfg(target_arch = "aarch64")]
use arm64 as native;
#[cfg(emulates_x64)]
mod x64;

pub use native::{processor, write_kuser_processor};

use crate::nt::crashreport::Note;
use crate::nt::platform::{SyscallFrame, UserRegs};
use crate::nt::process::Process;
use crate::nt::status::NtStatus;
use crate::nt::syscalls::Call;

/// The aarch64 kernel's carrier of an x64 thread's registers
/// (`arch::x64`), converted for the x64 ABI and back.
#[cfg(emulates_x64)]
use crate::nt::platform::x64::{from_carrier, to_carrier};

/// Calls the ABI of `$guest`: `native::$f(...)`, or `x64::$f(...)` for an
/// x64 process on the aarch64 kernel.
macro_rules! by_guest {
    ($guest:expr, $native:expr, $x64:expr) => {
        match $guest {
            Guest::Native => $native,
            #[cfg(emulates_x64)]
            Guest::X64 => $x64,
        }
    };
}

/// NtCreateThread in a WOW64 process (whose ABI is x64's on the aarch64
/// kernel: `Guest::of_machine`).
pub(in crate::nt) fn create_wow64_thread(
    call: &Call<'_>,
    ctx: &[u8],
    stack: (u64, u64, u64),
    suspended: bool,
) -> Result<crate::nt::object::ObjectRef, NtStatus> {
    by_guest!(
        call.process.guest,
        native::create_wow64_thread(call, ctx, stack, suspended),
        x64::create_wow64_thread(call, ctx, stack, suspended)
    )
}
/// Where system call argument `i` of the call in `frame` is, for a
/// process of `guest`.
pub fn syscall_arg(guest: Guest, frame: &SyscallFrame, i: usize) -> ArgSlot {
    by_guest!(
        guest,
        native::syscall_arg(frame, i),
        // The interpreter hands the call over as it stands (`arch::x64`).
        x64::saved_arg(&from_carrier(&frame.return_regs()), i)
    )
}

/// The same for the registers a thread made a system call with (as the
/// call returns with them: `thread::set_in_syscall`'s, a handover's).
pub fn saved_arg(guest: Guest, regs: &UserRegs, i: usize) -> ArgSlot {
    by_guest!(guest, native::saved_arg(regs, i), x64::saved_arg(&from_carrier(regs), i))
}

/// `regs` as if the call had been made without its first argument, the
/// second first and so on (register arguments only).
pub fn without_first_arg(guest: Guest, regs: &UserRegs) -> UserRegs {
    by_guest!(
        guest,
        native::without_first_arg(regs),
        to_carrier(&x64::without_first_arg(&from_carrier(regs)))
    )
}

/// Where the system call stub a thread of `process` is in was called from.
pub fn stub_return_address(process: &Process, regs: &UserRegs) -> Option<u64> {
    by_guest!(
        process.guest,
        native::stub_return_address(process, regs),
        x64::stub_return_address(process, &from_carrier(regs))
    )
}

/// The registers that call `entry(arg)` on a stack whose top is
/// `stack_top`, in a process of `guest`.
pub fn call_regs(guest: Guest, entry: u64, arg: u64, stack_top: u64) -> UserRegs {
    by_guest!(
        guest,
        native::call_regs(entry, arg, stack_top),
        to_carrier(&x64::call_regs(entry, arg, stack_top))
    )
}

/// The start through ntdll's LdrInitializeThunk (`thunk`) with the
/// CONTEXT of `start` at the top of its stack.
pub fn ldr_thunk_regs(
    process: &Process,
    start: &UserRegs,
    stack_top: u64,
    thunk: u64,
    ntdll: u64,
) -> Result<UserRegs, NtStatus> {
    by_guest!(
        process.guest,
        native::ldr_thunk_regs(process, start, stack_top, thunk, ntdll),
        x64::ldr_thunk_regs(process, &from_carrier(start), stack_top, thunk, ntdll)
            .map(|r| to_carrier(&r))
    )
}

/// The size of a CONTEXT record of `guest` (what NtCreateThread reads).
pub fn context_size(guest: Guest) -> usize {
    by_guest!(guest, native::context::SIZE, x64::context::SIZE)
}

/// The largest CONTEXT record any guest has.
#[cfg(not(emulates_x64))]
pub const MAX_CONTEXT_SIZE: usize = native::context::SIZE;
#[cfg(emulates_x64)]
pub const MAX_CONTEXT_SIZE: usize = if native::context::SIZE > x64::context::SIZE {
    native::context::SIZE
} else {
    x64::context::SIZE
};

/// What a new thread's CONTEXT (`context_size(guest)` bytes) says: its
/// registers and the start address ThreadQuerySetWin32StartAddress
/// reports.
pub fn thread_start(guest: Guest, ctx: &[u8]) -> (UserRegs, u64) {
    by_guest!(guest, native::thread_start(ctx), {
        let (regs, start) = x64::thread_start(ctx);
        (to_carrier(&regs), start)
    })
}

/// The crash report's register lines, in the ABI of the process the note
/// is about.
pub fn report_registers<T: core::fmt::Display>(note: &Note, stack: &[Option<T>]) {
    by_guest!(note.guest, native::report_registers(note, stack), x64::report_registers(note, stack))
}

pub(in crate::nt) fn nt_get_context_thread(call: &mut Call<'_>) -> NtStatus {
    by_guest!(
        call.process.guest,
        native::nt_get_context_thread(call),
        x64::nt_get_context_thread(call)
    )
}

pub(in crate::nt) fn nt_set_context_thread(call: &mut Call<'_>) -> NtStatus {
    by_guest!(
        call.process.guest,
        native::nt_set_context_thread(call),
        x64::nt_set_context_thread(call)
    )
}

/// ThreadWow64Context: the x86 CONTEXT of a WOW64 program's thread, for
/// any caller (Wow64GetThreadContext, and wow64.dll for its own program).
/// `at` is the caller's buffer, its length and where the length written
/// goes (0: nowhere). STATUS_INVALID_PARAMETER for any other thread.
pub(in crate::nt) fn wow64_context(
    call: &Call<'_>,
    object: &crate::nt::object::ObjectRef,
    at: (u64, u64, u64),
    set: bool,
) -> NtStatus {
    use crate::nt::object::ObjectBody;
    let ObjectBody::Thread(t) = &object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if t.process.wow64.is_none() {
        return NtStatus::INVALID_PARAMETER;
    }
    by_guest!(
        t.process.guest,
        native::wow64_context(call, object, at, set),
        x64::wow64_context(call, object, at, set)
    )
}

pub(in crate::nt) fn nt_continue(call: &mut Call<'_>) -> NtStatus {
    by_guest!(call.process.guest, native::nt_continue(call), x64::nt_continue(call))
}

pub(in crate::nt) fn gala_unhandled_exception(call: &mut Call<'_>) -> NtStatus {
    by_guest!(
        call.process.guest,
        native::gala_unhandled_exception(call),
        x64::gala_unhandled_exception(call)
    )
}

pub(in crate::nt) fn deliver_apc_after(call: &Call<'_>, status: NtStatus) -> NtStatus {
    by_guest!(
        call.process.guest,
        native::deliver_apc_after(call, status),
        x64::deliver_apc_after(call, status)
    )
}

pub(in crate::nt) fn deliver_special_apc(call: &Call<'_>, status: NtStatus) {
    by_guest!(
        call.process.guest,
        native::deliver_special_apc(call, status),
        x64::deliver_special_apc(call, status)
    )
}

/// A user-mode CPU exception's frame, as `process::on_user_exception`
/// handles it: the platform's own trap frame, and on the aarch64 kernel
/// the interpreter's x86-64 one for an x64 thread.
pub(in crate::nt) trait UserTrap {
    fn vector(&self) -> u8;
    fn ip(&self) -> u64;
    fn error_code(&self) -> u64;
    fn page_fault_access(&self) -> Option<crate::nt::platform::FaultAccess>;
    fn kind(&self) -> crate::nt::platform::TrapKind;
    fn fast_fail_code(&self) -> u64;
    /// The interrupted code's stack pointer, for an instrument that
    /// reads the stack of a thread the trap did not stop (`nt::watch`).
    fn sp(&self) -> u64;
    /// The interrupted code's registers, logged under `prefix` in the
    /// architecture's own dump (the same lines a crash report's register
    /// dump has). Nothing where the registers are not an x86-64 thread's,
    /// which is where no debug register is armed either (`nt::watch`).
    fn report_registers(&self, prefix: &str);
    /// Its sixteen general-purpose registers, in `Gpr` order and
    /// zero-padded.
    fn gprs(&self) -> [u64; 16];
    /// Resumes past the instruction the trap interrupted rather than on
    /// it, which an instruction breakpoint needs of whoever answers it:
    /// the fault is taken before the instruction runs, so returning to
    /// the same rip would take it again (`nt::watch`).
    fn resume_past_breakpoint(&mut self);
    /// The instruction pointer's name in logs ("rip", "pc").
    fn ip_name(&self) -> &'static str;
    fn exception_name(&self) -> &'static str;
    /// Whether the trap came from 32-bit code (a WOW64 thread's, CS 0x23),
    /// which Windows reports some exceptions differently for (#XM).
    fn compat(&self) -> bool;
    /// The interrupted thread's x87 and SSE controls and flags, through
    /// the thread's own state as its ABI keeps it (#MF, #XM).
    fn float_state(&self) -> crate::nt::process::FloatState;
    /// Hands the exception to the process's dispatcher (false: it cannot).
    fn deliver(&mut self, process: &Process, status: NtStatus, cr2: Option<u64>) -> bool;
    /// Keeps it for the crash report.
    fn keep_note(&self, process: &Process, status: NtStatus, cr2: Option<u64>);
    /// `imports=`'s trap pages (nt::traceimports): whether the fault was
    /// one and is answered.
    fn trace_imports(&mut self, process: &Process, addr: u64, execute: bool) -> bool;
}

impl UserTrap for crate::nt::platform::TrapFrame {
    fn vector(&self) -> u8 {
        self.vector()
    }
    fn ip(&self) -> u64 {
        self.ip()
    }
    fn error_code(&self) -> u64 {
        self.error_code()
    }
    fn page_fault_access(&self) -> Option<crate::nt::platform::FaultAccess> {
        self.page_fault_access()
    }
    fn kind(&self) -> crate::nt::platform::TrapKind {
        self.kind()
    }
    fn fast_fail_code(&self) -> u64 {
        self.fast_fail_code()
    }
    fn sp(&self) -> u64 {
        self.sp()
    }
    #[cfg(guest_x64)]
    fn report_registers(&self, prefix: &str) {
        x64::frame_registers(prefix, self);
    }
    #[cfg(guest_x64)]
    fn gprs(&self) -> [u64; 16] {
        x64::frame_gprs(self)
    }
    /// As `report_registers`: nothing arms a breakpoint on this frame.
    #[cfg(not(guest_x64))]
    fn gprs(&self) -> [u64; 16] {
        [0; 16]
    }
    /// ARM64's own debug registers are not armed (ARCHITECTURE
    /// "Watchpoints"), so no trap of one reaches here to be dumped.
    #[cfg(not(guest_x64))]
    fn report_registers(&self, _prefix: &str) {}
    #[cfg(guest_x64)]
    fn resume_past_breakpoint(&mut self) {
        crate::nt::platform::TrapFrame::resume_past_breakpoint(self);
    }
    /// As above: nothing arms an instruction breakpoint on this frame.
    #[cfg(not(guest_x64))]
    fn resume_past_breakpoint(&mut self) {}
    fn ip_name(&self) -> &'static str {
        crate::nt::platform::IP_NAME
    }
    fn exception_name(&self) -> &'static str {
        crate::nt::platform::exception_name(self.vector())
    }
    fn compat(&self) -> bool {
        #[cfg(guest_x64)]
        return x64::is_compat(self);
        #[cfg(not(guest_x64))]
        false
    }
    fn float_state(&self) -> crate::nt::process::FloatState {
        // An x86-64 thread's (ARM64 code raises neither #MF nor #XM).
        #[cfg(guest_x64)]
        return x64::float_state();
        #[cfg(not(guest_x64))]
        crate::nt::process::FloatState::default()
    }
    fn deliver(&mut self, process: &Process, status: NtStatus, cr2: Option<u64>) -> bool {
        native::deliver_to_user(process, self, status, cr2)
    }
    fn keep_note(&self, process: &Process, status: NtStatus, cr2: Option<u64>) {
        native::keep_note(process, self, status, self.ip(), cr2)
    }
    fn trace_imports(&mut self, process: &Process, addr: u64, execute: bool) -> bool {
        crate::nt::traceimports::resolve(process, self, addr, execute)
    }
}

/// An x64 thread's exception on the aarch64 kernel: the interpreter's
/// x86-64 trap frame (`arch::x64`), handed to the x64 ABI's dispatch.
#[cfg(emulates_x64)]
impl UserTrap for crate::nt::platform::x64_guest::TrapFrame {
    fn vector(&self) -> u8 {
        self.vector()
    }
    fn ip(&self) -> u64 {
        self.ip()
    }
    fn error_code(&self) -> u64 {
        self.error_code()
    }
    fn page_fault_access(&self) -> Option<crate::nt::platform::FaultAccess> {
        self.page_fault_access()
    }
    fn kind(&self) -> crate::nt::platform::TrapKind {
        self.kind()
    }
    fn fast_fail_code(&self) -> u64 {
        self.fast_fail_code()
    }
    fn sp(&self) -> u64 {
        self.sp()
    }
    fn report_registers(&self, prefix: &str) {
        x64::frame_registers(prefix, self);
    }
    fn gprs(&self) -> [u64; 16] {
        x64::frame_gprs(self)
    }
    fn resume_past_breakpoint(&mut self) {
        crate::nt::platform::x64_guest::TrapFrame::resume_past_breakpoint(self);
    }
    fn ip_name(&self) -> &'static str {
        crate::nt::platform::x64_guest::IP_NAME
    }
    fn exception_name(&self) -> &'static str {
        crate::nt::platform::x64_guest::exception_name(self.vector())
    }
    fn compat(&self) -> bool {
        x64::is_compat(self)
    }
    fn float_state(&self) -> crate::nt::process::FloatState {
        x64::float_state()
    }
    fn deliver(&mut self, process: &Process, status: NtStatus, cr2: Option<u64>) -> bool {
        x64::deliver_to_user(process, self, status, cr2)
    }
    fn keep_note(&self, process: &Process, status: NtStatus, cr2: Option<u64>) {
        x64::keep_note(process, self, status, self.ip(), cr2)
    }
    /// `imports=` arms ARM64 trap pages the interpreter never reaches the
    /// same way: not offered to x64 processes (`nt::traceimports`).
    fn trace_imports(&mut self, _: &Process, _: u64, _: bool) -> bool {
        false
    }
}

// ARM64's CONTEXT layout is plain data: the host's tests build it whatever
// the host is.
#[cfg(all(test, not(target_arch = "aarch64")))]
#[path = "arm64/context.rs"]
mod arm64_context;
