//! x86-64's register frames as data (ARCHITECTURE "The architecture
//! seam"): the system call frame, the user registers, the trap frame and
//! the x87/SSE/AVX state, with their accessors and nothing that touches a
//! processor. The x86-64 kernel saves them from and loads them into its
//! registers (`arch::x86_64`); the WebAssembly build (`arch::wasm`), whose
//! guest is x86-64 too (`guest_x64`), has them for the NT layer's x86-64
//! ABI without an x86-64 processor (and its user-mode interpreter fills
//! them, ROADMAP WA milestone 2 and XT).

use crate::mm::paging::USER_END;

/// gala's segment selectors (the kernel's GDT, `arch::x86_64::gdt`):
/// what a trap frame's CS says of the code it interrupted.
pub const KERNEL_CS: u16 = 0x10;
pub const KERNEL_SS: u16 = 0x18;
/// 32-bit compatibility-mode user code (RPL 3).
pub const USER32_CS: u16 = 0x20 | 3;
pub const USER_SS: u16 = 0x28 | 3;
pub const USER_CS: u16 = 0x30 | 3;

/// RFLAGS user mode runs with at the least: IF and the reserved bit 1.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))] // the x86-64 kernel's
pub(in crate::arch) const USER_RFLAGS: u64 = 0x202;

pub const VECTOR_NMI: u8 = 2;
pub const VECTOR_BREAKPOINT: u8 = 3;
pub const VECTOR_DOUBLE_FAULT: u8 = 8;
pub const VECTOR_PAGE_FAULT: u8 = 14;

/// x86-64's debug registers as a thread's own state: the four watched
/// addresses and the control register it armed (DR0-DR3 and DR7, through
/// NtSetContextThread with CONTEXT_DEBUG_REGISTERS), and the status the
/// last debug trap left (DR6, whose low four bits say which of the four
/// matched). DR4 and DR5 are aliases of DR6 and DR7 and have no place of
/// their own.
///
/// The thread's record is the truth and the processor holds one thread's
/// at a time: a switch to a thread that uses them loads them
/// (`percpu::load_debug_regs`), a debug trap reads DR6 back out of the
/// processor into the record, and the NT layer reports and takes the
/// record, never the registers (ARCHITECTURE "Watchpoints").
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct DebugRegs {
    /// DR0-DR3: the watched addresses.
    pub address: [u64; 4],
    /// DR6: which of the four the last trap matched, in bits 0-3, with
    /// the bits the processor leaves set around them.
    pub status: u64,
    /// DR7: which of the four are enabled, and for each the access and
    /// the length it watches. Zero means the thread watches nothing, and
    /// a switch to it costs no register write.
    pub control: u64,
}

/// DR7's bits a thread may arm: L0-L3 and G0-G3 (bits 0-7), bit 10
/// (which reads as one) and each register's R/W and LEN fields (bits
/// 16-31). Not LE and GE (8-9), RTM (11), GD (13: it makes the kernel's
/// own next MOV to a debug register a debug exception in ring 0), the
/// reserved bits, or bits 63:32, which a MOV to DR7 refuses with #GP
/// (Intel SDM Vol. 3 "Debug Control Register (DR7)", Vol. 2 MOV DR).
pub const DR7_USER: u64 = 0xffff_04ff;
/// DR6's bits a thread may write back: the low 32 (bits 63:32 are
/// reserved, and a MOV to DR6 with one of them set is #GP).
pub const DR6_USER: u64 = 0xffff_ffff;
/// DR7's eight enable bits (L0, G0, ... L3, G3).
const DR7_ENABLES: u64 = 0xff;
/// RW 10: an I/O watch, which the architecture defines only with CR4.DE
/// set (and gala has no port a program may watch).
const RW_IO: u64 = 0b10;

/// What `DebugRegs::sanitized` took away from a thread's registers.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Refused {
    /// The DR7 bits outside `DR7_USER`.
    pub control: u64,
    /// The DR6 bits outside `DR6_USER`.
    pub status: u64,
    /// The address registers disarmed (bit i for DRi): one that watched
    /// (or held) an address outside user space, or an I/O watch.
    pub slots: u8,
}

impl Refused {
    pub fn any(&self) -> bool {
        self.control != 0 || self.status != 0 || self.slots != 0
    }
}

impl DebugRegs {
    /// Whether the registers hold anything that matters to this thread:
    /// it watches an address, or a trap left a status a handler has yet
    /// to read. False for every thread that never armed one, which is
    /// what makes the switch free for them.
    pub fn in_use(&self) -> bool {
        self.control != 0 || self.status != 0
    }

    /// The registers as the processor may be given them for a user
    /// thread (ARCHITECTURE "Processor state from user mode"), and what
    /// that took away. DR7 and DR6 keep only `DR7_USER` and `DR6_USER`.
    /// An address register whose watched range is not inside user space
    /// -- a kernel address, a non-canonical one, or one whose length
    /// reaches past `USER_END` -- is disarmed: its enables and fields
    /// cleared and its address zeroed, whether or not it was enabled
    /// (no kernel address is ever loaded into DR0-DR3). So is an I/O
    /// watch. With no enable left, the record is the empty one, as
    /// Windows reads back a DR7 with none set.
    pub fn sanitized(&self) -> (DebugRegs, Refused) {
        let mut d = *self;
        let mut refused =
            Refused { control: d.control & !DR7_USER, status: d.status & !DR6_USER, slots: 0 };
        d.control &= DR7_USER;
        d.status &= DR6_USER;
        for (i, address) in d.address.iter_mut().enumerate() {
            let enables = 0b11u64 << (2 * i);
            let shift = 16 + 4 * i;
            let fields = (d.control >> shift) & 0xf;
            let armed = d.control & enables != 0;
            let rw = fields & 0b11;
            // LEN 00, 01, 11, 10: 1, 2, 4, 8 bytes; an instruction
            // breakpoint (RW 00) is one byte whatever LEN says.
            let len = match (rw, fields >> 2) {
                (0b00, _) | (_, 0b00) => 1,
                (_, 0b01) => 2,
                (_, 0b11) => 4,
                _ => 8,
            };
            let inside = address.checked_add(len).is_some_and(|end| end <= USER_END);
            if !inside || (armed && rw == RW_IO) {
                d.control &= !(enables | 0xf << shift);
                *address = 0;
                refused.slots |= 1 << i;
            }
        }
        if d.control & DR7_ENABLES == 0 {
            d.control = 0;
            d.address = [0; 4];
        }
        (d, refused)
    }
}

/// User registers at SYSCALL time, in stack order. The Windows x64 syscall
/// convention passes the number in rax and arguments in r10, rdx, r8, r9,
/// then on the user stack above a 0x28-byte area (return address + shadow).
///
/// Outside `arch` the frame is read and changed through its accessors: the
/// architecture-neutral ones (`number`, `result`, `ip`, `sp`, ...) and,
/// for the x86-64 ABIs only (`nt::abi`, `lx::abi`, gala-um), `gpr`.
#[repr(C)]
#[derive(Debug)]
pub struct SyscallFrame {
    pub(in crate::arch) r15: u64,
    pub(in crate::arch) r14: u64,
    pub(in crate::arch) r13: u64,
    pub(in crate::arch) r12: u64,
    pub(in crate::arch) rbp: u64,
    pub(in crate::arch) rbx: u64,
    pub(in crate::arch) rsi: u64,
    pub(in crate::arch) rdi: u64,
    pub(in crate::arch) r9: u64,
    pub(in crate::arch) r8: u64,
    pub(in crate::arch) rdx: u64,
    pub(in crate::arch) r10: u64,
    /// Syscall number on entry, return value (NTSTATUS) on exit.
    pub(in crate::arch) rax: u64,
    /// rcx: the return address.
    pub(in crate::arch) rip: u64,
    /// r11: the flags.
    pub(in crate::arch) rflags: u64,
    pub(in crate::arch) rsp: u64,
}

impl SyscallFrame {
    /// The frame of system call `number` made with the registers `regs`
    /// (rcx and r11 are taken to hold the return address and the flags,
    /// as SYSCALL leaves them): a call made again (a kernel handover's
    /// carried thread) or trapped elsewhere (gala-um).
    pub fn from_regs(regs: &UserRegs, number: u64) -> SyscallFrame {
        let g = &regs.gpr;
        SyscallFrame {
            r15: g[15],
            r14: g[14],
            r13: g[13],
            r12: g[12],
            rbp: g[5],
            rbx: g[3],
            rsi: g[6],
            rdi: g[7],
            r9: g[9],
            r8: g[8],
            rdx: g[2],
            r10: g[10],
            rax: number,
            rip: regs.rip,
            rflags: regs.rflags,
            rsp: g[4],
        }
    }

    /// The system call's number.
    pub fn number(&self) -> u64 {
        self.rax
    }

    /// The value the call returns (its number until it is set).
    pub fn result(&self) -> u64 {
        self.rax
    }

    pub fn set_result(&mut self, value: u64) {
        self.rax = value;
    }

    /// Where the call returns to.
    pub fn ip(&self) -> u64 {
        self.rip
    }

    /// The user stack pointer at the call.
    pub fn sp(&self) -> u64 {
        self.rsp
    }

    /// The user flags at the call.
    pub fn flags(&self) -> u64 {
        self.rflags
    }

    /// The registers user mode returns with: the frame's, the result in
    /// the return-value register (SYSRET leaves the return address in rcx
    /// and the flags in r11).
    pub fn return_regs(&self) -> UserRegs {
        syscall_regs(self)
    }

    /// x86-64: general-purpose register `r` at the call (rcx holds the
    /// return address and r11 the flags, as SYSCALL left them).
    pub fn gpr(&self, r: Gpr) -> u64 {
        syscall_regs(self).gpr[r as usize]
    }
}

const _: () = assert!(core::mem::size_of::<SyscallFrame>() == 16 * 8);

/// x86-64's general-purpose registers, in CONTEXT order (the order of
/// `UserRegs`' register file and of the handover's saved registers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gpr {
    Rax = 0,
    Rcx,
    Rdx,
    Rbx,
    Rsp,
    Rbp,
    Rsi,
    Rdi,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
}

/// A thread's user registers: what user mode runs with (a new thread's
/// first entry, a return through NtContinue, the state a suspended or
/// carried-over thread resumes with).
///
/// Outside `arch` they are read and changed through accessors: the
/// architecture-neutral ones (`ip`, `sp`, `flags`, the system call's
/// result, the handover state's words) and, for the x86-64 ABIs only
/// (`nt::abi`, `lx::abi`, gala-um), `new`, `gpr` and `gprs`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UserRegs {
    /// rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15 (`Gpr` order).
    pub(in crate::arch) gpr: [u64; 16],
    pub(in crate::arch) rip: u64,
    pub(in crate::arch) rflags: u64,
}

/// RFLAGS bits user mode may choose: CF, PF, AF, ZF, SF, DF, OF.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))] // the x86-64 kernel's
pub(in crate::arch) const USER_SETTABLE_FLAGS: u64 = 0xcd5;
const RSP_INDEX: usize = Gpr::Rsp as usize;

impl UserRegs {
    /// The words of the handover state format's saved registers
    /// (`to_words`).
    pub const WORDS: usize = 18;

    /// x86-64: the registers from their values (`gpr` in `Gpr` order).
    pub const fn new(gpr: [u64; 16], rip: u64, rflags: u64) -> UserRegs {
        UserRegs { gpr, rip, rflags }
    }

    /// Whether rip and rsp are user addresses (iretq to a non-canonical
    /// rip would fault in the kernel).
    pub fn is_valid(&self) -> bool {
        self.rip < USER_END && self.gpr[RSP_INDEX] < USER_END
    }

    /// The instruction pointer.
    pub fn ip(&self) -> u64 {
        self.rip
    }

    pub fn set_ip(&mut self, ip: u64) {
        self.rip = ip;
    }

    /// The stack pointer.
    pub fn sp(&self) -> u64 {
        self.gpr[RSP_INDEX]
    }

    pub fn set_sp(&mut self, sp: u64) {
        self.gpr[RSP_INDEX] = sp;
    }

    /// The flags (RFLAGS).
    pub fn flags(&self) -> u64 {
        self.rflags
    }

    pub fn set_flags(&mut self, flags: u64) {
        self.rflags = flags;
    }

    /// The register a system call returns its value in (rax).
    pub fn syscall_result(&self) -> u64 {
        self.gpr[Gpr::Rax as usize]
    }

    pub fn set_syscall_result(&mut self, value: u64) {
        self.gpr[Gpr::Rax as usize] = value;
    }

    /// x86-64: register `r`.
    pub fn gpr(&self, r: Gpr) -> u64 {
        self.gpr[r as usize]
    }

    pub fn set_gpr(&mut self, r: Gpr, value: u64) {
        self.gpr[r as usize] = value;
    }

    /// x86-64: the general-purpose registers (`Gpr` order).
    pub fn gprs(&self) -> &[u64; 16] {
        &self.gpr
    }

    pub fn gprs_mut(&mut self) -> &mut [u64; 16] {
        &mut self.gpr
    }

    /// The registers as the handover state format saves them (the 16
    /// general-purpose registers in `Gpr` order, rip, rflags).
    pub fn to_words(&self) -> [u64; Self::WORDS] {
        let mut w = [0u64; Self::WORDS];
        w[..16].copy_from_slice(&self.gpr);
        w[16] = self.rip;
        w[17] = self.rflags;
        w
    }

    /// The registers `to_words` saved.
    pub fn from_words(w: &[u64; Self::WORDS]) -> UserRegs {
        let mut gpr = [0u64; 16];
        gpr.copy_from_slice(&w[..16]);
        UserRegs { gpr, rip: w[16], rflags: w[17] }
    }
}

/// The user registers a SYSCALL frame returns with (SYSRET leaves the
/// return address in rcx and the flags in r11).
pub(in crate::arch) fn syscall_regs(f: &SyscallFrame) -> UserRegs {
    UserRegs {
        gpr: [
            f.rax, f.rip, f.rdx, f.rbx, f.rsp, f.rbp, f.rsi, f.rdi, f.r8, f.r9, f.r10, f.rflags,
            f.r12, f.r13, f.r14, f.r15,
        ],
        rip: f.rip,
        rflags: f.rflags,
    }
}

/// The user registers in an interrupt frame from user mode.
pub(in crate::arch) fn trap_regs(f: &TrapFrame) -> UserRegs {
    UserRegs {
        gpr: [
            f.rax, f.rcx, f.rdx, f.rbx, f.rsp, f.rbp, f.rsi, f.rdi, f.r8, f.r9, f.r10, f.r11,
            f.r12, f.r13, f.r14, f.r15,
        ],
        rip: f.rip,
        rflags: f.rflags,
    }
}

/// Writes `r` back into an interrupt frame from user mode (IRETQ then
/// returns with it; only user-settable flags are taken).
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))] // the x86-64 kernel's
pub(in crate::arch) fn set_trap_regs(f: &mut TrapFrame, r: &UserRegs) {
    let g = &r.gpr;
    (f.rax, f.rcx, f.rdx, f.rbx, f.rsp, f.rbp, f.rsi, f.rdi) =
        (g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7]);
    (f.r8, f.r9, f.r10, f.r11, f.r12, f.r13, f.r14, f.r15) =
        (g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
    f.rip = r.rip;
    f.rflags = (r.rflags & USER_SETTABLE_FLAGS) | USER_RFLAGS;
}

/// Register state saved by the entry stubs, in stack order.
#[repr(C)]
#[derive(Debug)]
pub struct TrapFrame {
    pub(in crate::arch) r15: u64,
    pub(in crate::arch) r14: u64,
    pub(in crate::arch) r13: u64,
    pub(in crate::arch) r12: u64,
    pub(in crate::arch) r11: u64,
    pub(in crate::arch) r10: u64,
    pub(in crate::arch) r9: u64,
    pub(in crate::arch) r8: u64,
    pub(in crate::arch) rbp: u64,
    pub(in crate::arch) rdi: u64,
    pub(in crate::arch) rsi: u64,
    pub(in crate::arch) rdx: u64,
    pub(in crate::arch) rcx: u64,
    pub(in crate::arch) rbx: u64,
    pub(in crate::arch) rax: u64,
    pub(in crate::arch) vector: u64,
    /// CPU-pushed error code, or 0 for vectors without one.
    pub(in crate::arch) error_code: u64,
    // Hardware interrupt frame.
    pub(in crate::arch) rip: u64,
    pub(in crate::arch) cs: u64,
    pub(in crate::arch) rflags: u64,
    pub(in crate::arch) rsp: u64,
    pub(in crate::arch) ss: u64,
}

use crate::arch::trap::{CpuMode, FaultAccess, TrapKind};

/// RFLAGS.RF, the resume flag: an instruction breakpoint is a fault and
/// not a trap, so the interrupted rip is still on the instruction that
/// matched and returning there would match again, forever. RF set on the
/// way back tells the processor to let that one instruction through; it
/// clears RF itself once the instruction retires, so the next one to
/// reach the address traps as this one did.
const RESUME_FLAG: u64 = 1 << 16;

impl TrapFrame {
    /// x86-64: the frame of a trap from 64- or 32-bit user code with the
    /// registers `regs` (gala-um's faults).
    pub fn from_user(regs: &UserRegs, vector: u64, error_code: u64, cs: u64, ss: u64) -> TrapFrame {
        use Gpr::*;
        let g = |r| regs.gpr(r);
        TrapFrame {
            r15: g(R15),
            r14: g(R14),
            r13: g(R13),
            r12: g(R12),
            r11: g(R11),
            r10: g(R10),
            r9: g(R9),
            r8: g(R8),
            rbp: g(Rbp),
            rdi: g(Rdi),
            rsi: g(Rsi),
            rdx: g(Rdx),
            rcx: g(Rcx),
            rbx: g(Rbx),
            rax: g(Rax),
            vector,
            error_code,
            rip: regs.ip(),
            cs,
            rflags: regs.flags(),
            rsp: regs.sp(),
            ss,
        }
    }

    pub fn from_user_mode(&self) -> bool {
        self.cs & 3 != 0
    }

    /// The interrupted code's mode.
    pub fn mode(&self) -> CpuMode {
        if !self.from_user_mode() {
            CpuMode::Kernel
        } else if self.cs == u64::from(USER32_CS) {
            CpuMode::User32
        } else {
            CpuMode::User
        }
    }

    /// The interrupted instruction pointer (for a trap, the instruction
    /// after the trapping one; for a fault, the faulting one).
    pub fn ip(&self) -> u64 {
        self.rip
    }

    pub fn set_ip(&mut self, ip: u64) {
        self.rip = ip;
    }

    /// The interrupted stack pointer.
    pub fn sp(&self) -> u64 {
        self.rsp
    }

    pub fn set_sp(&mut self, sp: u64) {
        self.rsp = sp;
    }

    /// The interrupted flags.
    pub fn flags(&self) -> u64 {
        self.rflags
    }

    /// Resumes past the instruction the trap interrupted rather than on
    /// it (`RESUME_FLAG`), which is what an instruction breakpoint needs
    /// of whoever answers it (`nt::watch`).
    pub fn resume_past_breakpoint(&mut self) {
        self.rflags |= RESUME_FLAG;
    }

    /// The interrupted code's registers.
    pub fn user_regs(&self) -> UserRegs {
        trap_regs(self)
    }

    /// The trap's number (the vector) and its error code (0 when it has
    /// none), as fault events and logs show them.
    pub fn vector(&self) -> u8 {
        self.vector as u8
    }

    pub fn error_code(&self) -> u64 {
        self.error_code
    }

    /// What the trap was.
    pub fn kind(&self) -> TrapKind {
        match self.vector as u8 {
            0 => TrapKind::DivideError,
            1 => TrapKind::SingleStep,
            VECTOR_BREAKPOINT => TrapKind::Breakpoint,
            6 => TrapKind::InvalidOpcode,
            13 => TrapKind::Protection,
            VECTOR_PAGE_FAULT => TrapKind::PageFault,
            16 => TrapKind::X87FloatingPoint,
            19 => TrapKind::SimdFloatingPoint,
            _ => TrapKind::Other,
        }
    }

    /// The address of the breakpoint instruction of a breakpoint trap
    /// (int3 leaves rip after its one byte).
    pub fn breakpoint_address(&self) -> u64 {
        self.rip.wrapping_sub(1)
    }

    /// A fast fail's code (`__fastfail`'s argument: rcx). x86-64's `int
    /// 0x29` is not told apart yet (it raises #GP: TrapKind::Protection).
    pub fn fast_fail_code(&self) -> u64 {
        self.rcx
    }

    /// The registers a call's first four integer arguments arrive in
    /// (x86-64: rcx, rdx, r8, r9). An import trap takes a call at the
    /// callee's entry, before any of its own code has run, so these are
    /// that call's arguments. An argument past the fourth is on the
    /// stack and a floating-point one is in an SSE register: neither is
    /// read (docs/OBSERVABILITY.md, "Import tracing").
    pub fn arg_regs(&self) -> [u64; 4] {
        [self.rcx, self.rdx, self.r8, self.r9]
    }

    /// The register a call's answer comes back in. Read at a fault on a
    /// return, where the callee has run nothing since its `ret`, so it
    /// still holds what the call gave back (`imports_answers=`,
    /// nt::traceimports).
    pub fn answer(&self) -> u64 {
        self.rax
    }

    /// Where the call this frame is in left its return address: on
    /// x86-64 the call pushed it, so it is the word at the stack
    /// pointer and `read` is what fetches it from the program's memory.
    /// None when that word cannot be read.
    pub fn return_address(&self, read: impl FnOnce(u64) -> Option<u64>) -> Option<u64> {
        read(self.rsp)
    }

    /// Puts `value` where the call left its return address, so that it
    /// returns there instead; true when it did. `write` is the
    /// program's memory, for the same reason as above.
    pub fn set_return_address(&mut self, value: u64, write: impl FnOnce(u64, u64) -> bool) -> bool {
        write(self.rsp, value)
    }

    /// The stack pointer a return from the call this frame is in will
    /// arrive with: on x86-64 the `ret` pops the address the call
    /// pushed, so it is eight bytes above this one. What matches a
    /// return to the call it belongs to (`imports_answers=`).
    pub fn call_return_sp(&self) -> u64 {
        self.rsp.wrapping_add(8)
    }

    /// Replaces every integer register holding `find` with `put`; true
    /// when at least one did. For a fault at an address a register holds
    /// a stale copy of (`imports=`: an import's value read as data,
    /// nt::traceimports), which the right value in the register and the
    /// instruction taken again answer. rsp and rip are not registers an
    /// address operand is read from, and are left alone.
    pub fn swap_reg(&mut self, find: u64, put: u64) -> bool {
        let mut swapped = false;
        for reg in [
            &mut self.rax,
            &mut self.rbx,
            &mut self.rcx,
            &mut self.rdx,
            &mut self.rsi,
            &mut self.rdi,
            &mut self.rbp,
            &mut self.r8,
            &mut self.r9,
            &mut self.r10,
            &mut self.r11,
            &mut self.r12,
            &mut self.r13,
            &mut self.r14,
            &mut self.r15,
        ] {
            if *reg == find {
                *reg = put;
                swapped = true;
            }
        }
        swapped
    }

    /// A page fault's access (the error code's bits: 1 write, 4
    /// instruction fetch); None for other traps.
    pub fn page_fault_access(&self) -> Option<FaultAccess> {
        (self.vector as u8 == VECTOR_PAGE_FAULT).then(|| self.access())
    }

    /// The access the error code describes, read as a page fault's.
    pub fn access(&self) -> FaultAccess {
        match self.error_code {
            e if e & (1 << 4) != 0 => FaultAccess::Execute,
            e if e & (1 << 1) != 0 => FaultAccess::Write,
            _ => FaultAccess::Read,
        }
    }

    /// x86-64: the code and stack segment selectors.
    pub fn segments(&self) -> (u64, u64) {
        (self.cs, self.ss)
    }

    pub fn set_segments(&mut self, cs: u64, ss: u64) {
        (self.cs, self.ss) = (cs, ss);
    }

    /// The frame pointer and stack pointer a kernel backtrace starts from.
    #[cfg_attr(target_arch = "aarch64", allow(dead_code))] // x86-64's and wasm32's kernel frames
    pub(in crate::arch) fn frame_pointers(&self) -> (u64, u64) {
        (self.rbp, self.rsp)
    }
}

const _: () = assert!(core::mem::size_of::<TrapFrame>() == 22 * 8);

/// The names of the instruction and stack pointers in the state dump's
/// lines.
pub const IP_NAME: &str = "rip";
pub const SP_NAME: &str = "rsp";

pub fn exception_name(vector: u8) -> &'static str {
    const NAMES: [&str; 32] = [
        "divide error (#DE)",
        "debug (#DB)",
        "non-maskable interrupt",
        "breakpoint (#BP)",
        "overflow (#OF)",
        "bound range exceeded (#BR)",
        "invalid opcode (#UD)",
        "device not available (#NM)",
        "double fault (#DF)",
        "coprocessor segment overrun",
        "invalid TSS (#TS)",
        "segment not present (#NP)",
        "stack-segment fault (#SS)",
        "general protection (#GP)",
        "page fault (#PF)",
        "reserved (15)",
        "x87 floating-point (#MF)",
        "alignment check (#AC)",
        "machine check (#MC)",
        "SIMD floating-point (#XM)",
        "virtualization (#VE)",
        "control protection (#CP)",
        "reserved (22)",
        "reserved (23)",
        "reserved (24)",
        "reserved (25)",
        "reserved (26)",
        "reserved (27)",
        "hypervisor injection (#HV)",
        "VMM communication (#VC)",
        "security (#SX)",
        "reserved (31)",
    ];
    NAMES.get(usize::from(vector)).copied().unwrap_or("external interrupt")
}

/// The x87/SSE/AVX state's layout and the state as a value (the
/// processor's part, saving and loading it, is `arch::x86_64::xstate`).
pub mod xstate {
    /// State components (XCR0 bits; XSTATE_* feature numbers in winnt.h).
    pub const X87: u64 = 1 << 0;
    pub const SSE: u64 = 1 << 1;
    pub const AVX: u64 = 1 << 2;
    pub const OPMASK: u64 = 1 << 5;
    pub const ZMM_HI256: u64 = 1 << 6;
    pub const HI16_ZMM: u64 = 1 << 7;
    pub const LEGACY: u64 = X87 | SSE;
    pub const AVX512: u64 = OPMASK | ZMM_HI256 | HI16_ZMM;
    /// What gala enables when the CPU has it: Windows 11's user-mode set
    /// (MPX, PKRU, AMX and the supervisor components stay off).
    pub const SUPPORTED: u64 = LEGACY | AVX | AVX512;

    /// The legacy (FXSAVE) region and the XSAVE header.
    pub const LEGACY_SIZE: usize = 512;
    pub const HEADER_SIZE: usize = 64;
    /// Offset and size of each extended component in the standard format
    /// (component number = index; 0 and 1 live in the legacy region).
    pub const COMPONENTS: [(usize, usize); 8] = [
        (0, 160),     // x87: FCW..ST7 (FltSave's first 160 bytes)
        (160, 256),   // SSE: XMM0-15 (FltSave + 160)
        (576, 256),   // AVX: the upper halves of YMM0-15
        (960, 64),    // MPX BNDREGS (never enabled)
        (1024, 64),   // MPX BNDCSR (never enabled)
        (1088, 64),   // AVX-512 opmask k0-k7
        (1152, 512),  // AVX-512 ZMM_Hi256: upper halves of ZMM0-15
        (1664, 1024), // AVX-512 Hi16_ZMM: ZMM16-31
    ];
    /// The largest area gala uses: every SUPPORTED component.
    pub const MAX_SIZE: usize = 2688;

    const MXCSR: usize = 24;
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))] // the x86-64 kernel's
    const MXCSR_MASK: usize = 28;
    const XSTATE_BV: usize = LEGACY_SIZE;
    const XCOMP_BV: usize = LEGACY_SIZE + 8;
    const DEFAULT_MXCSR: u32 = 0x1f80;
    const DEFAULT_FCW: u16 = 0x037f;

    /// x87/SSE/AVX(-512) register state in the standard XSAVE layout: the
    /// legacy region (CONTEXT.FltSave's layout), the header (XSTATE_BV: the
    /// components not in their initial state), then the extended components.
    /// Only the first `size()` bytes are used.
    #[repr(C, align(64))]
    #[derive(Clone)]
    pub struct XState(pub(in crate::arch) [u8; MAX_SIZE]);

    impl core::fmt::Debug for XState {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("XState").field("bv", &self.bv()).field("mxcsr", &self.mxcsr()).finish()
        }
    }

    impl PartialEq for XState {
        fn eq(&self, other: &Self) -> bool {
            self.0[..] == other.0[..]
        }
    }
    impl Eq for XState {}

    impl XState {
        /// The power-on state: FCW 0x037f, MXCSR 0x1f80 (all exceptions
        /// masked), everything else zero; x87 and SSE marked present so that
        /// XRSTOR loads these values.
        pub const fn initial() -> Self {
            let mut a = [0; MAX_SIZE];
            a[0] = DEFAULT_FCW as u8;
            a[1] = (DEFAULT_FCW >> 8) as u8;
            a[MXCSR] = DEFAULT_MXCSR as u8;
            a[MXCSR + 1] = (DEFAULT_MXCSR >> 8) as u8;
            a[XSTATE_BV] = LEGACY as u8;
            XState(a)
        }

        /// The state with `legacy` as its x87/SSE part (an FXSAVE image).
        pub fn from_legacy(legacy: &[u8; LEGACY_SIZE]) -> Self {
            let mut s = Self::initial();
            s.set_legacy(legacy);
            s
        }

        /// The state as the processor saves it (the standard XSAVE image; the
        /// first `size()` bytes are in use): what the Linux signal frame's
        /// FPU state and gala-um's host context hold.
        pub fn bytes(&self) -> &[u8; MAX_SIZE] {
            &self.0
        }

        pub fn bytes_mut(&mut self) -> &mut [u8; MAX_SIZE] {
            &mut self.0
        }

        /// The FXSAVE image (CONTEXT.FltSave).
        pub fn legacy(&self) -> &[u8; LEGACY_SIZE] {
            self.0[..LEGACY_SIZE].try_into().unwrap_or(&[0; LEGACY_SIZE])
        }

        pub fn set_legacy(&mut self, legacy: &[u8; LEGACY_SIZE]) {
            // The XSAVE header is not part of the legacy region; bytes 464..512
            // are software-available and kept.
            self.0[..LEGACY_SIZE].copy_from_slice(legacy);
            self.set_bv(self.bv() | LEGACY);
        }

        /// XSTATE_BV: which components hold values (the others are in their
        /// initial state, whatever their bytes say).
        pub fn bv(&self) -> u64 {
            u64::from_le_bytes(self.0[XSTATE_BV..XSTATE_BV + 8].try_into().unwrap_or([0; 8]))
        }

        pub fn set_bv(&mut self, bv: u64) {
            self.0[XSTATE_BV..XSTATE_BV + 8].copy_from_slice(&bv.to_le_bytes());
        }

        pub fn mxcsr(&self) -> u32 {
            u32::from_le_bytes(self.0[MXCSR..MXCSR + 4].try_into().unwrap_or([0; 4]))
        }

        pub fn set_mxcsr(&mut self, value: u32) {
            self.0[MXCSR..MXCSR + 4].copy_from_slice(&value.to_le_bytes());
        }

        /// Component `i` (2 and up: the extended ones) as bytes.
        pub fn component(&self, i: usize) -> &[u8] {
            let (offset, len) = COMPONENTS[i];
            &self.0[offset..offset + len]
        }

        /// Component `i`'s bytes to change; marks it present.
        pub fn component_mut(&mut self, i: usize) -> &mut [u8] {
            self.set_bv(self.bv() | 1 << i);
            let (offset, len) = COMPONENTS[i];
            &mut self.0[offset..offset + len]
        }

        /// Writes the initial values of the components (of `mask`) that
        /// XSTATE_BV says are in their initial state, so the bytes can be read
        /// as data (XSAVEOPT does not write such components). XSTATE_BV stays.
        pub fn normalize(&mut self, mask: u64) {
            let bv = self.bv();
            if mask & X87 != 0 && bv & X87 == 0 {
                // FCW 0x037f, everything else of the x87 part (FSW, FTW, FOP,
                // FIP, FDP, ST0-7) zero; MXCSR (bytes 24..32) is SSE's.
                let mxcsr: [u8; 8] = self.0[MXCSR..MXCSR + 8].try_into().unwrap_or([0; 8]);
                self.0[..160].fill(0);
                self.0[..2].copy_from_slice(&DEFAULT_FCW.to_le_bytes());
                self.0[MXCSR..MXCSR + 8].copy_from_slice(&mxcsr);
            }
            if mask & SSE != 0 && bv & SSE == 0 {
                self.0[160..416].fill(0);
            }
            for (i, &(offset, len)) in COMPONENTS.iter().enumerate().skip(2) {
                if mask & (1 << i) != 0 && bv & (1 << i) == 0 {
                    self.0[offset..offset + len].fill(0);
                }
            }
        }

        /// Makes the state safe to load with XRSTOR/FXRSTOR, however it was
        /// filled in (from a program's CONTEXT, a handover record): only the
        /// enabled components, the standard format, reserved header bytes
        /// zero, MXCSR with only the bits `mxcsr_mask` allows.
        pub fn sanitize(&mut self, enabled: u64, mxcsr_mask: u32) {
            self.set_bv(self.bv() & enabled);
            self.0[XCOMP_BV..LEGACY_SIZE + HEADER_SIZE].fill(0);
            self.set_mxcsr(self.mxcsr() & mxcsr_mask);
        }
    }

    /// MXCSR bits the CPU supports (FXSAVE's MXCSR_MASK; 0 means the default).
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))] // the x86-64 kernel's
    pub(in crate::arch) fn mxcsr_mask(state: &XState) -> u32 {
        match u32::from_le_bytes(state.0[MXCSR_MASK..MXCSR_MASK + 4].try_into().unwrap_or([0; 4])) {
            0 => 0xffbf,
            m => m,
        }
    }

    /// The standard-format size of the components in `mask` (the legacy
    /// region and the header at least).
    pub fn size_of(mask: u64) -> usize {
        let mut size = LEGACY_SIZE + HEADER_SIZE;
        for (i, &(offset, len)) in COMPONENTS.iter().enumerate().skip(2) {
            if mask & (1 << i) != 0 {
                size = size.max(offset + len);
            }
        }
        size
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn sizes_and_layout() {
            assert_eq!(size_of(LEGACY), 576);
            assert_eq!(size_of(LEGACY | AVX), 832);
            assert_eq!(size_of(SUPPORTED), MAX_SIZE);
            let s = XState::initial();
            assert_eq!(s.mxcsr(), 0x1f80);
            assert_eq!(s.bv(), LEGACY);
        }

        #[test]
        fn normalize_fills_initial_components() {
            let mut s = XState([0xee; MAX_SIZE]);
            s.set_bv(0);
            s.set_mxcsr(0x1f80);
            s.normalize(LEGACY | AVX);
            assert_eq!(&s.0[..2], &[0x7f, 0x03]);
            assert!(s.0[2..24].iter().all(|&b| b == 0));
            assert_eq!(s.mxcsr(), 0x1f80);
            assert!(s.0[160..416].iter().all(|&b| b == 0));
            assert!(s.component(2).iter().all(|&b| b == 0));
            // Not enabled: left alone.
            assert!(s.component(5).iter().all(|&b| b == 0xee));
            assert_eq!(s.bv(), 0);
        }

        #[test]
        fn sanitize_and_component_mut() {
            let mut s = XState::initial();
            s.0[XCOMP_BV] = 1;
            s.0[LEGACY_SIZE + 20] = 5;
            s.set_bv(0xff);
            s.set_mxcsr(0xffff_ffff);
            s.sanitize(LEGACY | AVX, 0xffbf);
            assert_eq!(s.bv(), 7);
            assert!(s.0[XCOMP_BV..LEGACY_SIZE + HEADER_SIZE].iter().all(|&b| b == 0));
            assert_eq!(s.mxcsr(), 0xffbf);
            let mut s = XState::initial();
            s.component_mut(2)[0] = 9;
            assert_eq!(s.bv(), 7);
            assert_eq!(s.0[576], 9);
        }
    }
}

#[cfg(test)]
mod debug_regs_tests {
    use super::*;

    /// DR7 for a 4-byte write watch in DR0 (watch_test's DR7_WRITE_4).
    const WRITE_4: u64 = 1 | (0b01 << 16) | (0b11 << 18);

    fn regs(address: u64, status: u64, control: u64) -> DebugRegs {
        DebugRegs { address: [address, 0, 0, 0], status, control }
    }

    #[test]
    fn a_valid_watch_is_kept_as_written() {
        let d = regs(0x40_1000, 0xffff_0ff1, WRITE_4 | 0x400);
        assert_eq!(d.sanitized(), (d, Refused::default()));
    }

    #[test]
    fn dr7_and_dr6_keep_only_what_the_processor_accepts_from_a_program() {
        let gd = 1 << 13;
        let (d, r) = regs(0x40_1000, 1 << 40 | 1, WRITE_4 | 1 << 32 | gd | 0x300).sanitized();
        assert_eq!(d, regs(0x40_1000, 1, WRITE_4));
        assert_eq!(r, Refused { control: 1 << 32 | gd | 0x300, status: 1 << 40, slots: 0 });
        assert!(r.any());
    }

    #[test]
    fn a_watch_outside_user_space_is_disarmed() {
        // In the kernel's half, not canonical, and one whose eight bytes
        // reach past the end of user space.
        let write_8 = 1 | (0b01 << 16) | (0b10 << 18);
        for address in [0xffff_f800_0000_0000, USER_END, USER_END - 4] {
            let (d, r) = regs(address, 0, write_8).sanitized();
            assert_eq!(d, DebugRegs::default(), "{address:#x}");
            assert_eq!(r.slots, 1);
        }
        // Eight bytes that end exactly at the end are inside.
        let (d, r) = regs(USER_END - 8, 0, write_8).sanitized();
        assert_eq!((d.address[0], r.slots), (USER_END - 8, 0));
        // An instruction breakpoint is one byte whatever LEN says.
        let exec = 1 | (0b11 << 18);
        assert_eq!(regs(USER_END - 1, 0, exec).sanitized().1.slots, 0);
    }

    #[test]
    fn a_kernel_address_in_a_disabled_register_is_not_kept_either() {
        let mut d = regs(0x40_1000, 0, WRITE_4);
        d.address[2] = 0xffff_ffff_8000_0000;
        let (s, r) = d.sanitized();
        assert_eq!(s, regs(0x40_1000, 0, WRITE_4));
        assert_eq!(r.slots, 0b100);
    }

    #[test]
    fn an_io_watch_is_disarmed_and_the_rest_stays() {
        let io = (1 << 2) | (0b10 << 20) | (0b11 << 22);
        let mut d = regs(0x40_1000, 0, WRITE_4 | io);
        d.address[1] = 0x80;
        let (s, r) = d.sanitized();
        assert_eq!(s, regs(0x40_1000, 0, WRITE_4));
        assert_eq!(r.slots, 0b10);
    }
}
