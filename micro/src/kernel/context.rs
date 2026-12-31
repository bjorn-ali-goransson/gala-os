//! CONTEXT, the x64 record of a thread's registers (its public layout,
//! 0x4d0 bytes): what exceptions and APCs leave on a program's stack, and
//! the services that read and set it.

use super::status::*;
use super::{Answer, CURRENT_THREAD, Call, Kernel, Platform};
use crate::mem::USER_TOP;
use crate::pe::{u16_at, u32_at, u64_at};
use x64emu::Cpu;
use x64emu::cpu::{CS32, CS64, FXSAVE_SIZE, MXCSR_MASK, RAX, RSP};
use x64emu::flags::{IF, USER_WRITABLE};

pub const SIZE: usize = 0x4d0;
const FLAGS: usize = 0x30;
const MXCSR: usize = 0x34;
const SEG_CS: usize = 0x38;
const SEG_DS: usize = 0x3a;
const SEG_SS: usize = 0x42;
const EFLAGS: usize = 0x44;
const DR0: usize = 0x48;
const DR7: usize = 0x70;
const GPR: usize = 0x78;
const RIP: usize = 0xf8;
/// FltSave, an FXSAVE image.
const FLOATS: u64 = 0x100;
const USER_DS: u16 = 0x2b;

// ContextFlags' parts, each with CONTEXT_AMD64.
const CONTROL: u32 = 0x10_0001;
const INTEGER: u32 = 0x10_0002;
const SEGMENTS: u32 = 0x10_0004;
const FLOATING_POINT: u32 = 0x10_0008;
const DEBUG_REGISTERS: u32 = 0x10_0010;

const THREAD_SUSPEND_RESUME: u32 = 2;
const THREAD_GET_CONTEXT: u32 = 8;
const THREAD_SET_CONTEXT: u32 = 0x10;
const MAXIMUM_SUSPEND_COUNT: u32 = 127;

/// The CONTEXT's first 0x100 bytes: everything but FltSave and what comes
/// after it, which is written straight from the processor's state.
pub type Head = [u8; 0x100];

fn has(flags: u32, part: u32) -> bool {
    flags & part == part
}

fn set(b: &mut [u8], at: usize, v: &[u8]) {
    b[at..at + v.len()].copy_from_slice(v);
}

/// Writes the parts of a CONTEXT that `flags` names.
fn fill(b: &mut Head, cpu: &Cpu, flags: u32) {
    if has(flags, CONTROL) {
        set(b, SEG_CS, &cpu.cs.to_le_bytes());
        set(b, SEG_SS, &USER_DS.to_le_bytes());
        set(b, EFLAGS, &((cpu.rflags() | IF) as u32).to_le_bytes());
        set(b, GPR + 8 * RSP, &cpu.gpr[RSP].to_le_bytes());
        set(b, RIP, &cpu.rip.to_le_bytes());
    }
    if has(flags, INTEGER) {
        for (n, r) in cpu.gpr.iter().enumerate().filter(|(n, _)| *n != RSP) {
            set(b, GPR + 8 * n, &r.to_le_bytes());
        }
    }
    if has(flags, SEGMENTS) {
        for at in (SEG_DS..SEG_SS).step_by(2) {
            set(b, at, &USER_DS.to_le_bytes());
        }
    }
    if has(flags, FLOATING_POINT) {
        set(b, MXCSR, &cpu.mxcsr.to_le_bytes());
    }
    if has(flags, DEBUG_REGISTERS) {
        b[DR0..GPR].fill(0); // none can be armed (`refuse_watch`)
    }
}

/// A full CONTEXT's head (CONTEXT_FULL | CONTEXT_SEGMENTS).
pub fn full(cpu: &Cpu) -> Head {
    let mut b = [0; 0x100];
    let flags = CONTROL | INTEGER | SEGMENTS | FLOATING_POINT;
    set(&mut b, FLAGS, &flags.to_le_bytes());
    fill(&mut b, cpu, flags);
    b
}

/// MACHINE_FRAME: rip, cs, rflags, rsp and ss of the code `head` goes back
/// to, which the dispatchers' unwind data reads above the CONTEXT.
pub fn machine_frame(head: &Head) -> [u8; 40] {
    let mut m = [0u8; 40];
    for (to, from) in [(0, RIP), (0x18, GPR + 8 * RSP)] {
        m[to..to + 8].copy_from_slice(&head[from..from + 8]);
    }
    m[0x08..0x0a].copy_from_slice(&head[SEG_CS..SEG_CS + 2]);
    m[0x10..0x14].copy_from_slice(&head[EFLAGS..EFLAGS + 4]);
    m[0x20..0x22].copy_from_slice(&head[SEG_SS..SEG_SS + 2]);
    m
}

/// Loads the control and integer registers that `flags` names. The flags
/// are those a program may set, as the processor's IRET leaves them.
fn apply(cpu: &mut Cpu, b: &Head, flags: u32) {
    let word = |at| u64_at(b, at).unwrap_or(0);
    if has(flags, INTEGER) {
        for (n, r) in cpu.gpr.iter_mut().enumerate().filter(|(n, _)| *n != RSP) {
            *r = word(GPR + 8 * n);
        }
    }
    if has(flags, CONTROL) {
        cpu.gpr[RSP] = word(GPR + 8 * RSP);
        cpu.rip = word(RIP);
        cpu.cs = if u16_at(b, SEG_CS) == Some(CS32) { CS32 } else { CS64 };
        let bits = u64::from(u32_at(b, EFLAGS).unwrap_or(0));
        cpu.set_rflags(bits & USER_WRITABLE | IF);
    }
}

/// A new thread's processor: the CONTEXT's floating-point part does not
/// count (Windows 11, fpu_test).
pub fn begin(cpu: &mut Cpu, b: &Head) {
    apply(cpu, b, CONTROL | INTEGER);
}

impl<P: Platform> Kernel<'_, P> {
    /// Writes the first part of thread `i`'s CONTEXT at `at` on its stack.
    #[inline(never)]
    pub(super) fn push_head(&mut self, i: usize, at: u64) -> bool {
        let head = self.threads[i].as_ref().map(|t| full(&t.cpu));
        head.is_some_and(|head| self.push(i, at, &head))
    }

    /// Writes the floating-point part of thread `i`'s CONTEXT at `at` on its
    /// stack, and zeros up to the CONTEXT's end and `gap` bytes past it.
    /// (The `Head` is its caller's, after this: the two together would be
    /// the deepest the kernel's stack gets.)
    #[inline(never)]
    pub(super) fn push_floats(&mut self, i: usize, at: u64, gap: usize) -> bool {
        static ZEROS: [u8; 0x200] = [0; 0x200];
        let mut floats = [0; FXSAVE_SIZE];
        if let Some(t) = &self.threads[i] {
            t.cpu.fxsave(&mut floats);
        }
        self.push(i, at + FLOATS, &floats) && self.push(i, at + 0x300, &ZEROS[..SIZE - 0x300 + gap])
    }

    /// The thread of `handle` for a service that needs `access`: the type
    /// comes before the rights.
    pub(super) fn thread_for(&self, i: usize, handle: u64, access: u32) -> Call<Option<usize>> {
        let (_, slot) = self.thread(i, handle)?;
        if handle != CURRENT_THREAD {
            self.body(handle, access)?;
        }
        Ok(slot)
    }

    /// NtSuspendThread(thread, previous count)
    pub(super) fn suspend_thread(&mut self, i: usize, handle: u64, previous: u64) -> Call<()> {
        let slot = self.thread_for(i, handle, THREAD_SUSPEND_RESUME)?;
        let t = slot.and_then(|s| self.threads[s].as_mut()).ok_or(STATUS_THREAD_IS_TERMINATING)?;
        if t.suspended >= MAXIMUM_SUSPEND_COUNT {
            return Err(STATUS_SUSPEND_COUNT_EXCEEDED);
        }
        t.suspended += 1;
        let before = t.suspended - 1;
        self.put_if(previous, &before.to_le_bytes())
    }

    /// NtGetContextThread(thread, context): the parts its flags name. A
    /// thread in a system call shows its state at the call.
    #[inline(never)]
    pub(super) fn get_context(&mut self, i: usize, handle: u64, at: u64) -> Call<()> {
        let slot = self.thread_for(i, handle, THREAD_GET_CONTEXT)?;
        let mut head: Head = self.get(at)?;
        let flags = u32_at(&head, FLAGS).unwrap_or(0);
        let t = slot.and_then(|s| self.threads[s].as_mut()).ok_or(STATUS_UNSUCCESSFUL)?;
        if slot == Some(i) {
            t.cpu.gpr[RAX] = 0; // as the call returns
        }
        fill(&mut head, &t.cpu, flags);
        if has(flags, FLOATING_POINT) {
            let mut floats = [0; FXSAVE_SIZE];
            t.cpu.fxsave(&mut floats);
            self.put(at.wrapping_add(FLOATS), &floats)?;
        }
        self.put(at, &head)
    }

    /// Loads the parts of the CONTEXT at `at` that its flags and `control`
    /// name into thread `slot`: all of them or, on an error, nothing.
    fn load_context(&mut self, slot: usize, at: u64, control: u32) -> Call<()> {
        let head: Head = self.get(at)?;
        let flags = u32_at(&head, FLAGS).unwrap_or(0);
        let mut floats = [0; FXSAVE_SIZE];
        if has(flags, FLOATING_POINT) {
            self.get_into(at.wrapping_add(FLOATS), &mut floats)?;
        }
        let Some(t) = &mut self.threads[slot] else { return Err(STATUS_UNSUCCESSFUL) };
        // Checked before anything changes.
        if has(flags | control, CONTROL) {
            let (rip, rsp) = (u64_at(&head, RIP), u64_at(&head, GPR + 8 * RSP));
            if rip.is_none_or(|a| a >= USER_TOP) || rsp.is_none_or(|a| a >= USER_TOP) {
                return Err(STATUS_INVALID_PARAMETER);
            }
        }
        apply(&mut t.cpu, &head, flags | control);
        if has(flags, FLOATING_POINT) {
            t.cpu.fxrstor(&floats);
            t.cpu.mxcsr = u32_at(&head, MXCSR).unwrap_or(0) & MXCSR_MASK;
        }
        let armed = u64_at(&head, DR7).unwrap_or(0) & 0xff != 0;
        if has(flags, DEBUG_REGISTERS) && armed {
            // It reads back as disarmed.
            self.gap("a watchpoint in the debug registers");
        }
        Ok(())
    }

    /// NtSetContextThread(thread, context)
    #[inline(never)]
    pub(super) fn set_context(&mut self, i: usize, handle: u64, at: u64) -> Call<Answer> {
        let slot = self.thread_for(i, handle, THREAD_SET_CONTEXT)?;
        self.load_own(i, slot == Some(i), slot.ok_or(STATUS_UNSUCCESSFUL)?, at, 0)
    }

    /// NtContinue(context, test alert): goes on from the CONTEXT, after the
    /// first user APC if it is to look for one.
    #[inline(never)]
    pub(super) fn continue_from(&mut self, i: usize, at: u64, test_alert: bool) -> Call<Answer> {
        self.load_own(i, true, i, at, CONTROL | INTEGER)?;
        if test_alert {
            self.deliver_apc(i, false);
        }
        Ok(Answer::Nothing)
    }

    /// `load_context`; the caller's own registers are those of the call
    /// returning success, less what the CONTEXT says.
    fn load_own(
        &mut self,
        i: usize,
        own: bool,
        slot: usize,
        at: u64,
        control: u32,
    ) -> Call<Answer> {
        if !own {
            return self.load_context(slot, at, control).map(|()| Answer::Status(STATUS_SUCCESS));
        }
        if let Some(t) = &mut self.threads[i] {
            t.cpu.gpr[RAX] = 0;
        }
        self.load_context(i, at, control).map(|()| Answer::Nothing)
    }
}
