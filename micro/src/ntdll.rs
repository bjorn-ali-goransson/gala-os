//! The program's ntdll: a second image next to it, where its first thread
//! starts and where the kernel hands it exceptions and APCs; and the
//! services that programs reach through its exports.

use super::exception::frame_below;
use super::status::*;
use super::{Answer, Body, Call, Kernel, Platform, context};
use crate::pe::Image;
use x64emu::Cpu;
use x64emu::cpu::{RCX, RDX, RSP};

/// Addresses in the ntdll the program has.
pub(super) struct Ntdll<'a> {
    file: &'a [u8],
    base: u64,
    /// LdrInitializeThunk.
    start: u64,
    /// KiUserExceptionDispatcher.
    pub exceptions: u64,
    /// KiUserApcDispatcher.
    pub apcs: u64,
}

impl<'a, P: Platform> Kernel<'a, P> {
    /// Gives the program the ntdll.dll in `file`. Without one a program has
    /// no handlers (an exception ends it) and no APCs.
    pub fn ntdll(&mut self, file: &'a [u8]) -> &mut Self {
        self.ntdll = Some(Ntdll { file, base: 0, start: 0, exceptions: 0, apcs: 0 });
        self
    }

    /// Maps the ntdll, if there is one.
    pub(super) fn load_ntdll(&mut self) -> Result<(), &'static str> {
        let Some(ntdll) = &mut self.ntdll else { return Ok(()) };
        let image = Image::parse(ntdll.file)?;
        self.space.load(image)?;
        let find = |name: &[u8]| {
            let at = image.export(name).filter(|&at| at < image.size);
            at.map(|at| image.base + u64::from(at)).ok_or("its ntdll lacks an entry point")
        };
        *ntdll = Ntdll {
            file: ntdll.file,
            base: image.base,
            start: find(b"LdrInitializeThunk")?,
            exceptions: find(b"KiUserExceptionDispatcher")?,
            apcs: find(b"KiUserApcDispatcher")?,
        };
        Ok(())
    }

    /// The first thread, `cpu` at the program's entry point, starts in the
    /// ntdll instead: LdrInitializeThunk(CONTEXT of `cpu`, ntdll's base),
    /// which goes on to `cpu` with NtContinue.
    pub(super) fn start_in_ntdll(&mut self, i: usize) -> Option<()> {
        let Some(ntdll) = &self.ntdll else { return Some(()) };
        let (start, base) = (ntdll.start, ntdll.base);
        let t = self.threads[i].as_mut()?;
        let at = frame_below(t.cpu.gpr[RSP], context::SIZE as u64)?;
        t.cpu.gpr[RSP] = at - 0x28;
        let head = context::full(&t.cpu);
        let pushed = self.push_context(i, at, &head, 0);
        let t = self.threads[i].as_mut().filter(|_| pushed)?;
        // rsp as if called, with the callee's home area above it.
        let mut cpu = Cpu { rip: start, gs_base: t.cpu.gs_base, ..Cpu::default() };
        (cpu.gpr[RCX], cpu.gpr[RDX], cpu.gpr[RSP]) = (at, base, at - 0x58);
        cpu.x87 = t.cpu.x87;
        t.cpu = cpu;
        Some(())
    }

    /// NtQueryVirtualMemory's MemoryMappedFilenameInformation: a
    /// UNICODE_STRING and the NT path of the image at `addr`.
    pub(super) fn mapped_name(&mut self, addr: u64, out: u64, room: u64, ret: u64) -> Call<()> {
        const SYSTEM: &str = "Windows\\System32\\ntdll.dll";
        let base = self.space.image_at(addr).ok_or(STATUS_INVALID_ADDRESS)?;
        let is_ntdll = self.ntdll.as_ref().is_some_and(|n| n.base == base);
        let name = if is_ntdll { SYSTEM } else { self.name };
        let mut b = [0u8; 16 + 2 * 128];
        let mut end = 16;
        for c in "\\Device\\HarddiskVolume1\\".chars().chain(name.chars()).take(127) {
            let c = u16::try_from(u32::from(c)).unwrap_or(u16::from(b'?'));
            b[end..end + 2].copy_from_slice(&c.to_le_bytes());
            end += 2;
        }
        let len = end as u16 - 16;
        end += 2; // the NUL
        b[..2].copy_from_slice(&len.to_le_bytes());
        b[2..4].copy_from_slice(&(len + 2).to_le_bytes());
        b[8..16].copy_from_slice(&out.wrapping_add(16).to_le_bytes());
        self.put_if(ret, &(end as u64).to_le_bytes())?;
        if room < end as u64 {
            return Err(STATUS_BUFFER_OVERFLOW);
        }
        self.put(out, &b[..end])
    }

    /// The services `dispatch` does not have.
    pub(super) fn more_services(
        &mut self,
        i: usize,
        number: u32,
        a: [u64; 4],
        rsp: u64,
    ) -> Call<Answer> {
        let [a0, a1, a2, a3] = a;
        let mutant = Body::Mutant { owner: None, count: 0, abandoned: false };
        let semaphore = Body::Semaphore { count: 0, maximum: 0 };
        let timer = Body::Timer { auto: false, signaled: false, due: None, period: 0 };
        Ok(match number {
            0x43 => self.continue_from(i, a0, a1 as u8 != 0)?,
            0x18d => self.set_context(i, a0, a1)?,
            0xf2 => self.get_context(i, a0, a1).into(),
            0x1bc => self.suspend_thread(i, a0, a1).into(),
            // NtQueueApcThread(thread, routine, three arguments)
            0x45 => {
                let last = self.arg(rsp, 4)?;
                self.queue_apc(i, a0, a1, [a2, a3, last], false).into()
            }
            // NtQueueApcThreadEx2(thread, reserve, flags, routine, three
            // arguments): there are no reserve objects.
            0x7f4e => {
                let args = [self.arg(rsp, 4)?, self.arg(rsp, 5)?, self.arg(rsp, 6)?];
                if a2 > 1 || a1 != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                self.queue_apc(i, a0, a3, args, a2 == 1).into()
            }
            // NtCreateMutant(out, access, attributes, owned)
            0xc3 => {
                let owned = a3 as u8 != 0;
                let owner = owned.then_some(i as u8);
                let body = Body::Mutant { owner, count: owned.into(), abandoned: false };
                self.create(a0, a1 as u32, a2, body).into()
            }
            0x12c => self.open(a0, a1 as u32, a2, mutant).into(),
            0x20 => self.release_mutant(i, a0, a1).into(),
            0xcf => {
                let maximum = self.arg(rsp, 4)? as i32;
                self.create_semaphore(a, maximum).into()
            }
            0x12f => self.open(a0, a1 as u32, a2, semaphore).into(),
            0x0a => self.release_semaphore(a0, a1 as i32, a2).into(),
            0x13d => self.open(a0, a1 as u32, a2, timer).into(),
            0x19e => self.set_timer(i, a, rsp).into(),
            0xbd => self.cancel_timer(a0, a1).into(),
            0x146 | 0x15a | 0x15f => {
                let returned = self.arg(rsp, 4)?;
                let like = [mutant, semaphore, timer][match number {
                    0x146 => 0,
                    0x15a => 1,
                    _ => 2,
                }];
                self.query_object(i, a, returned, like).into()
            }
            0x7f00 => self.record_missing(a).into(),
            0x7f5c => self.report_exception(a, false).into(),
            0x7f5d => self.report_exception(a, true).into(),
            _ => self.unknown(number, "a system service"),
        })
    }

    /// Argument `n` (from 4) of a system call: above the return address and
    /// the home area.
    pub(super) fn arg(&mut self, rsp: u64, n: u64) -> Call<u64> {
        self.get_u64(rsp.wrapping_add(8 * n + 8))
    }
}
