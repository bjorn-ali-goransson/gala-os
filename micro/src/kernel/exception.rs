//! Processor exceptions: their status and parameters as Windows gives
//! them, and their delivery to ntdll's KiUserExceptionDispatcher, which
//! finds the handlers in user mode. Without an ntdll, or without room on
//! the thread's stack, an exception ends the program.

use super::context::{self, Head};
use super::status::*;
use super::{Call, Kernel, Log, PAGE, Platform};
use core::fmt::Write;
use x64emu::cpu::{BP, CS64, DB, DE, GP, MF, PF, RSP, UD, XM};
use x64emu::flags::TF;

/// The frame KiUserExceptionDispatcher gets at rsp: the CONTEXT, the
/// EXCEPTION_RECORD and the machine frame (as gala's kernel lays it out,
/// ARCHITECTURE "Exceptions").
const RECORD_AT: usize = 0x4f0;
const MACHINE_AT: usize = 0x590;
const FRAME: u64 = 0x5c0;

/// The STATUS_FLOAT_* of the first of these unmasked exceptions (the
/// status bits of x87 and MXCSR alike), in the SDM's order of priority.
fn float_status(pending: u32, stack_fault: bool) -> u32 {
    match pending.trailing_zeros() {
        0 if stack_fault => STATUS_FLOAT_STACK_CHECK,
        0 => STATUS_FLOAT_INVALID_OPERATION,
        1 => STATUS_FLOAT_DENORMAL_OPERAND,
        2 => STATUS_FLOAT_DIVIDE_BY_ZERO,
        3 => STATUS_FLOAT_OVERFLOW,
        4 => STATUS_FLOAT_UNDERFLOW,
        _ => STATUS_FLOAT_INEXACT_RESULT,
    }
}

impl<P: Platform> Kernel<'_, P> {
    /// Thread `i`'s processor raised `vector`.
    pub(super) fn exception(&mut self, i: usize, vector: u8, error: u64, cr2: Option<u64>) {
        if self.space.out_of_memory {
            return; // `schedule` says so and ends the program
        }
        let Some(t) = &mut self.threads[i] else { return };
        // The access: 0 a read, 1 a write, 8 an instruction fetch.
        let access = if error & 0x10 != 0 { 8 } else { error >> 1 & 1 };
        let mut info = [access, cr2.unwrap_or(u64::MAX)];
        let (status, count) = match vector {
            PF => {
                let addr = cr2.unwrap_or(0);
                let status = if self.space.take_guard(addr) {
                    match self.grow_stack(i, addr) {
                        Ok(()) => return,
                        Err(status) => status,
                    }
                } else {
                    STATUS_ACCESS_VIOLATION
                };
                (status, 2)
            }
            GP => {
                info[0] = 0; // the error code is no access's
                (STATUS_ACCESS_VIOLATION, 2)
            }
            DE => (STATUS_INTEGER_DIVIDE_BY_ZERO, 0),
            DB => {
                // A handler that wants the next step sets TF again.
                let flags = t.cpu.rflags() & !TF;
                t.cpu.set_rflags(flags);
                (STATUS_SINGLE_STEP, 0)
            }
            BP => {
                // The trap is after the int3, the exception at it.
                t.cpu.rip = t.cpu.rip.wrapping_sub(1);
                info[0] = 0;
                (STATUS_BREAKPOINT, 1)
            }
            UD => (STATUS_ILLEGAL_INSTRUCTION, 0),
            MF => {
                let (fcw, fsw) = (u32::from(t.cpu.x87.fcw), u32::from(t.cpu.x87.fsw));
                (float_status(fsw & !fcw & 0x3f, fsw & 0x40 != 0), 0)
            }
            XM => {
                let csr = t.cpu.mxcsr;
                info = [0, csr.into()];
                (float_status(csr & !(csr >> 7) & 0x3f, false), 2)
            }
            // __fastfail: by its contract no handler runs.
            0x29 => return self.fatal(i, STATUS_STACK_BUFFER_OVERRUN, None),
            _ => (STATUS_ACCESS_VIOLATION, 0),
        };
        self.raise(i, status, &info[..count], cr2);
    }

    /// Hands the exception at thread `i`'s rip to its ntdll, or ends the
    /// program.
    pub(super) fn raise(&mut self, i: usize, status: u32, info: &[u64], addr: Option<u64>) {
        let dispatcher = self.ntdll.as_ref().map(|n| n.exceptions);
        let at = self.threads[i].as_ref().and_then(|t| frame_below(t.cpu.gpr[RSP], FRAME));
        let pushed = dispatcher.zip(at).is_some_and(|(to, at)| {
            self.push_floats(i, at, RECORD_AT - context::SIZE)
                && self.push_exception(i, to, at, (status, info))
        });
        if !pushed {
            if self.space.out_of_memory {
                return;
            }
            if dispatcher.is_some() {
                log!(self, "{}: no room on the stack for an exception's frame", self.name);
            }
            self.fatal(i, status, addr);
        }
    }

    #[inline(never)]
    fn push_exception(
        &mut self,
        i: usize,
        to: u64,
        at: u64,
        (status, info): (u32, &[u64]),
    ) -> bool {
        let Some(t) = &self.threads[i] else { return false };
        let (rip, head) = (t.cpu.rip, context::full(&t.cpu));
        let mut record = [0u8; 0x98];
        record[..4].copy_from_slice(&status.to_le_bytes());
        record[0x10..0x18].copy_from_slice(&rip.to_le_bytes());
        record[0x18] = info.len().min(15) as u8;
        for (to, v) in record[0x20..].chunks_exact_mut(8).zip(info) {
            to.copy_from_slice(&v.to_le_bytes());
        }
        self.push(i, at, &head)
            && self.push(i, at + RECORD_AT as u64, &record)
            && self.push(i, at + MACHINE_AT as u64, &context::machine_frame(&head))
            && self.enter(i, to, at)
    }

    /// Thread `i` goes on at `rip` of its ntdll with the frame at `rsp`.
    pub(super) fn enter(&mut self, i: usize, rip: u64, rsp: u64) -> bool {
        let Some(t) = &mut self.threads[i] else { return false };
        t.cpu.rip = rip;
        t.cpu.gpr[RSP] = rsp;
        t.cpu.cs = CS64;
        let flags = t.cpu.rflags() & !TF;
        t.cpu.set_rflags(flags);
        true
    }

    /// Writes to thread `i`'s stack as its own code would: a touched guard
    /// page moves down.
    pub(super) fn push(&mut self, i: usize, at: u64, bytes: &[u8]) -> bool {
        // Each fault but the last uses up a guard page; a frame's part
        // lies in two pages at most.
        for _ in 0..3 {
            let Err(fault) = self.space.write(at, bytes) else { return true };
            if !self.space.take_guard(fault.addr)
                || self.grow_stack(i, fault.addr) == Err(STATUS_GUARD_PAGE_VIOLATION)
            {
                return false;
            }
        }
        false
    }

    // --- What gala's ntdll reports ------------------------------------------

    /// GalaRecordMissing(name, length, what, detail)
    #[inline(never)]
    pub(super) fn record_missing(&mut self, a: [u64; 4]) -> Call<()> {
        let mut name = [0u8; 64];
        let name = self.reported_name(a[0], a[1], &mut name)?;
        // gala micro's kernel32 told the program that there is no RAM.
        if a[2] as u32 == 0x100 {
            log!(self, "{}: {name}: no RAM for {} bytes: the program is told", self.name, a[3]);
            self.say_memory();
            return Ok(());
        }
        // 9 and up: waits, lookups and handled exceptions, which are none.
        let kind = if matches!(a[2] as u32, 1..=8 | 11) { "gap" } else { "ntdll" };
        self.gaps = self.gaps.saturating_add(u32::from(kind == "gap"));
        log!(self, "{kind}: {name} ({}, {:#x})", a[2] as u32, a[3]);
        Ok(())
    }

    /// GalaStartupModule(name, length, status, imported): what ntdll's
    /// startup loaded for the process, as Windows' loads kernel32 into every
    /// one, or failed to, which ends the process.
    #[inline(never)]
    pub(super) fn startup_module(&mut self, a: [u64; 4]) -> Call<()> {
        let mut dll = [0u8; 64];
        let dll = self.reported_name(a[0], a[1], &mut dll)?;
        let (status, imported) = (a[2] as u32, a[3] != 0);
        if status != 0 {
            log!(self, "{}: {dll}, which its startup loads, did not load: {status:#x}", self.name);
        } else {
            let import = if imported { "which it imports too" } else { "not by an import" };
            log!(self, "{}: {dll} loaded by its startup, {import}", self.name);
        }
        Ok(())
    }

    /// The name in a report, fit to print: its first 64 bytes.
    fn reported_name<'n>(&mut self, at: u64, len: u64, to: &'n mut [u8; 64]) -> Call<&'n str> {
        let name = &mut to[..len.min(64) as usize];
        self.get_into(at, name)?;
        for b in name.iter_mut().filter(|b| !matches!(b, b' '..=b'~')) {
            *b = b'?';
        }
        Ok(core::str::from_utf8(name).unwrap_or("?"))
    }

    /// GalaUnhandledException(record, context, walk) and
    /// GalaHandledException(record, resume, count, 32-bit): no fault says
    /// anything of an exception raised in user mode, so these do.
    pub(super) fn report_exception(&mut self, a: [u64; 4], handled: bool) -> Call<()> {
        if a[0] == 0 {
            log!(self, "{}: its filter goes on past the exception", self.name);
            return Ok(());
        }
        let code = u32::from_le_bytes(self.get(a[0])?);
        let at = self.get_u64(a[0].wrapping_add(0x10))?;
        if handled {
            log!(
                self,
                "{}: exception {code:#x} at {at:#x} handled ({} so far), on to {:#x}",
                self.name,
                a[2],
                a[1]
            );
        } else {
            log!(self, "{}: exception {code:#x} at {at:#x}: no handler took it", self.name);
        }
        Ok(())
    }
}

/// Where a frame of `size` bytes goes below `rsp`: 64-byte aligned.
pub(super) fn frame_below(rsp: u64, size: u64) -> Option<u64> {
    rsp.checked_sub(size).map(|at| at & !0x3f)
}

const _: () = assert!(size_of::<Head>() == 0x100 && FRAME < PAGE as u64);
