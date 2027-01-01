//! Executing instructions: the integer instructions, control flow, string
//! instructions, the system instructions user mode has, and the dispatch
//! to `sse` and `x87`. Each instruction's behaviour is the SDM Vol. 2
//! entry's "Operation" and "Flags Affected" (and the AMD APM Vol. 3 where
//! Intel leaves a result undefined and AMD defines it).
//!
//! Compatibility mode (a WOW64 thread's 32-bit code, `Cpu::cs` 0x23):
//! instructions decoded by `decode32`, addresses, the stack pointer and
//! rip kept to 32 bits (an address wraps at 4 GiB, as the processor's
//! linear address does there), the stack 4 bytes a slot; far CALL, JMP,
//! RET and IRET move between it and 64-bit mode (`far_to`).
//!
//! Atomicity: an instruction reads and checks everything that can fault
//! (loads, then its one store) before it changes a register, so a fault
//! leaves the processor as it was before the instruction (a REP string
//! instruction: as it was before the iteration that faulted).

use crate::cpu::{
    BP, Bus, Cpu, DB, DE, Exit, GP, MemFault, PF, RAX, RBP, RCX, RDI, RDX, RSI, RSP, UD,
};
use crate::decode::{self, DecodeError, Insn, LOCK, MAX_LEN, Map, NONE, RIP, Seg};
use crate::flags::{self, AF, CF, DF, OF, Op, PF as FLAG_PF, SF, TF, ZF, mask, sign};

/// What an executed instruction does to rip.
pub(crate) enum Step {
    /// The next instruction.
    Next,
    /// A branch.
    Jump(u64),
    /// Stays (a REP instruction with iterations left).
    Stay,
    /// SYSCALL (rip moves on).
    Syscall,
}

pub(crate) type R<T> = Result<T, Exit>;

/// Most iterations of a REP instruction in one step: it is restartable,
/// so the platform gets control back (and the budget counts them). The
/// x64 JIT's REP MOVS/STOS stops after as many (`x64jit::translate`), so
/// `x64jit=diff` sees both stop at the same iteration.
pub const REP_CHUNK: u64 = 4096;

pub(crate) fn pf(f: MemFault) -> Exit {
    Exit::Exception { vector: PF, error: f.error_code(), cr2: Some(f.addr) }
}

pub(crate) fn fault(vector: u8, error: u64) -> Exit {
    Exit::Exception { vector, error, cr2: None }
}

pub(crate) fn ud() -> Exit {
    fault(UD, 0)
}

pub(crate) fn gp0() -> Exit {
    fault(GP, 0)
}

/// Runs instructions from `cpu.rip` until one leaves the interpreter
/// (a system call, an exception), `budget` instructions have retired, or
/// a far transfer changed the mode (`Exit::Budget` then too: the
/// platform chooses how the other mode's code runs).
pub fn run<B: Bus>(cpu: &mut Cpu, bus: &mut B, budget: u64) -> Exit {
    // A run stays in one mode: compatibility mode's accesses wrap at
    // 4 GiB (`Linear`).
    let bus = &mut Linear { bus, m32: cpu.compat() };
    let mut left = budget;
    let mode = cpu.cs;
    while left > 0 && cpu.cs == mode {
        let trap = cpu.flags.bits & TF != 0;
        match step_counted(cpu, bus) {
            Ok(n) => left = left.saturating_sub(n),
            Err(e) => return e,
        }
        // TF (as it was before the instruction): a debug trap after it.
        if trap {
            cpu.stats.exceptions += 1;
            return fault(DB, 0);
        }
    }
    Exit::Budget
}

/// `step`, and what it adds to the counts.
#[inline]
pub(crate) fn step_counted<B: Bus>(cpu: &mut Cpu, bus: &mut B) -> R<u64> {
    let done = step(cpu, bus);
    let stats = &mut cpu.stats;
    match &done {
        Ok(n) => stats.retired += n,
        Err(Exit::Syscall) => {
            stats.retired += 1;
            stats.syscalls += 1;
        }
        Err(e) => {
            stats.exceptions += 1;
            if let Exit::Unimplemented { .. } = e {
                stats.unimplemented += 1;
            }
        }
    }
    done
}

/// 32-bit code's linear addresses: 4 GiB, past which an address wraps.
const WRAP: u64 = 1 << 32;

/// The platform's memory as the mode's linear addresses reach it. In
/// compatibility mode an access (or code) that starts below 4 GiB and
/// runs past it wraps byte by byte to address 0, as the processor's
/// linear address does there (observed on an Intel Xeon: such a load or
/// store faults at address 0, ARCHITECTURE "x86 programs on ARM64"):
/// it is made in two parts, the bytes below 4 GiB and the rest at 0.
/// Nothing of it reaches past 4 GiB, the 64-bit half of a WOW64 process.
/// The `Bus` keeps its contract: a split store writes both parts or
/// neither (the first part is put back as it was when the second
/// faults). Named limit: a LOCKed access split this way is not atomic
/// (its compare and its two stores are separate accesses).
pub(crate) struct Linear<'a, B: Bus> {
    pub(crate) bus: &'a mut B,
    pub(crate) m32: bool,
}

impl<B: Bus> Linear<'_, B> {
    /// The bytes below 4 GiB of an access of `len` at `addr` that
    /// wraps (None when it does not).
    fn split(&self, addr: u64, len: usize) -> Option<usize> {
        let below = WRAP.checked_sub(addr)?;
        (self.m32 && below < len as u64).then_some(below as usize)
    }
}

impl<B: Bus> Linear<'_, B> {
    /// Stores `n` bytes at `addr` and the rest at 0, or none of them: both
    /// places are first written with what they hold (at most an FXSAVE
    /// image, 512 bytes, so that the ends stand for the pages between).
    #[cold]
    #[inline(never)]
    fn store_apart(&mut self, addr: u64, data: &[u8], n: usize) -> Result<(), MemFault> {
        let (low, high) = data.split_at(n);
        for at in [addr, addr + low.len() as u64 - 1, 0, high.len() as u64 - 1] {
            let mut b = [0];
            self.bus.load(at, &mut b).map_err(|f| MemFault { write: true, ..f })?;
            self.bus.store(at, &b)?;
        }
        self.bus.store(addr, low)?;
        self.bus.store(0, high)
    }
}

impl<B: Bus> Bus for Linear<'_, B> {
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        let Some(n) = self.split(addr, buf.len()) else { return self.bus.load(addr, buf) };
        let (low, high) = buf.split_at_mut(n);
        self.bus.load(addr, low)?;
        self.bus.load(0, high)
    }

    fn store(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        match self.split(addr, data.len()) {
            None => self.bus.store(addr, data),
            Some(n) => self.store_apart(addr, data, n),
        }
    }

    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<MemFault>) {
        let Some(n) = self.split(addr, buf.len()) else { return self.bus.fetch(addr, buf) };
        let (low, high) = buf.split_at_mut(n);
        match self.bus.fetch(addr, low) {
            (k, f) if k < n => (k, f),
            _ => {
                let (k, f) = self.bus.fetch(0, high);
                (n + k, f)
            }
        }
    }

    fn cmpxchg(
        &mut self,
        addr: u64,
        size: u8,
        expected: u128,
        new: u128,
    ) -> Result<u128, MemFault> {
        if self.split(addr, usize::from(size)).is_none() {
            return self.bus.cmpxchg(addr, size, expected, new);
        }
        let len = usize::from(size);
        let mut b = [0u8; 16];
        self.load(addr, &mut b[..len])?;
        let old = u128::from_le_bytes(b);
        // x86 writes the old value back when the compare fails.
        let put = if old == expected { new } else { old };
        self.store(addr, &put.to_le_bytes()[..len])?;
        Ok(old)
    }

    fn fence(&mut self) {
        self.bus.fence();
    }

    fn rdtsc(&mut self) -> u64 {
        self.bus.rdtsc()
    }

    fn tsc_aux(&mut self) -> u32 {
        self.bus.tsc_aux()
    }

    fn rdrand(&mut self) -> Option<u64> {
        self.bus.rdrand()
    }

    fn copy(&mut self, to: u64, from: u64, len: usize, unit: usize) -> usize {
        if self.m32 { 0 } else { self.bus.copy(to, from, len, unit) }
    }

    fn fill(&mut self, to: u64, unit: &[u8], len: usize) -> usize {
        if self.m32 { 0 } else { self.bus.fill(to, unit, len) }
    }
}

/// Executes one instruction; how many retired (REP iterations).
fn step<B: Bus>(c: &mut Cpu, bus: &mut B) -> R<u64> {
    let mut code = [0u8; MAX_LEN];
    let (n, fetch_fault) = bus.fetch(c.rip, &mut code);
    let insn = match decode::decode_in(&code[..n], c.compat()) {
        Ok(i) => i,
        Err(DecodeError::Invalid) => return Err(ud()),
        Err(DecodeError::Truncated(at)) => {
            return Err(match fetch_fault {
                Some(f) if at >= n && n < MAX_LEN => pf(f),
                _ => gp0(),
            });
        }
    };
    let next = lin(&insn, c.rip.wrapping_add(u64::from(insn.len)));
    let mut iterations = 1;
    match exec(c, bus, &insn, next, &code, &mut iterations)? {
        Step::Next => c.rip = next,
        Step::Jump(t) => {
            // A far transfer's target is the new mode's (`far_to` keeps
            // it to 32 bits for compatibility mode).
            let t = if c.compat() { t & 0xffff_ffff } else { t };
            c.note_branch(t);
            c.rip = t;
        }
        Step::Stay => {}
        Step::Syscall => {
            // SYSCALL keeps the return address in rcx and the flags in r11
            // (SDM Vol. 2B, SYSCALL), which the platform's system call
            // reads as the processor's (a Windows thread's context in a
            // system call has them so).
            c.rip = next;
            c.gpr[crate::cpu::RCX] = next;
            c.gpr[11] = c.rflags();
            return Err(Exit::Syscall);
        }
    }
    Ok(iterations)
}

pub(crate) fn unimplemented(code: &[u8; MAX_LEN], len: u8) -> Exit {
    Exit::Unimplemented { bytes: *code, len }
}

// ---- operands ------------------------------------------------------------

/// Where an operand is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Loc {
    Reg(u8),
    Mem(u64),
}

/// A linear address as `i`'s mode has it: compatibility mode's are 32
/// bits (an address past 4 GiB wraps, as the processor's does there).
pub(crate) fn lin(i: &Insn, a: u64) -> u64 {
    if i.m32 { a & 0xffff_ffff } else { a }
}

/// An address of `i`'s address size (`Insn::asize`).
pub(crate) fn amask(i: &Insn) -> u64 {
    match i.asize() {
        2 => 0xffff,
        4 => 0xffff_ffff,
        _ => u64::MAX,
    }
}

/// The effective address of `i`'s memory operand within its segment (the
/// offset, of the address size), as LEA gives it.
pub(crate) fn offset(c: &Cpu, i: &Insn, next: u64) -> u64 {
    let Some(m) = i.mem else { return 0 };
    let mut a = (m.disp as i64) as u64;
    if m.base == RIP {
        a = a.wrapping_add(next);
    } else if m.base != NONE {
        a = a.wrapping_add(c.gpr[usize::from(m.base)]);
    }
    if m.index != NONE {
        a = a.wrapping_add(c.gpr[usize::from(m.index)].wrapping_mul(u64::from(m.scale)));
    }
    if m.addr16 {
        a &= 0xffff;
    } else if m.addr32 {
        a &= 0xffff_ffff;
    }
    a
}

/// The linear address of `i`'s memory operand (segment base added).
pub(crate) fn ea(c: &Cpu, i: &Insn, next: u64) -> u64 {
    if i.mem.is_none() {
        return 0;
    }
    lin(i, seg_base(c, i).wrapping_add(offset(c, i, next)))
}

pub(crate) fn seg_base(c: &Cpu, i: &Insn) -> u64 {
    match i.seg {
        Seg::None => 0,
        Seg::Fs => c.fs_base,
        Seg::Gs => c.gs_base,
    }
}

pub(crate) fn rm_loc(c: &Cpu, i: &Insn, next: u64) -> Loc {
    if i.mem.is_some() { Loc::Mem(ea(c, i, next)) } else { Loc::Reg(i.rm()) }
}

pub(crate) fn get_reg(c: &Cpu, r: u8, size: u8, rex: bool) -> u64 {
    let r = usize::from(r);
    match size {
        1 if !rex && (4..8).contains(&r) => (c.gpr[r - 4] >> 8) & 0xff,
        _ => c.gpr[r] & mask(size),
    }
}

pub(crate) fn set_reg(c: &mut Cpu, r: u8, size: u8, v: u64, rex: bool) {
    let r = usize::from(r);
    match size {
        1 if !rex && (4..8).contains(&r) => {
            c.gpr[r - 4] = (c.gpr[r - 4] & !0xff00) | ((v & 0xff) << 8);
        }
        1 => c.gpr[r] = (c.gpr[r] & !0xff) | (v & 0xff),
        2 => c.gpr[r] = (c.gpr[r] & !0xffff) | (v & 0xffff),
        4 => c.gpr[r] = v & 0xffff_ffff,
        _ => c.gpr[r] = v,
    }
}

pub(crate) fn load<B: Bus>(bus: &mut B, addr: u64, size: u8) -> R<u64> {
    let mut b = [0u8; 8];
    bus.load(addr, &mut b[..usize::from(size)]).map_err(pf)?;
    Ok(u64::from_le_bytes(b))
}

pub(crate) fn store<B: Bus>(bus: &mut B, addr: u64, size: u8, v: u64) -> R<()> {
    bus.store(addr, &v.to_le_bytes()[..usize::from(size)]).map_err(pf)
}

pub(crate) fn load128<B: Bus>(bus: &mut B, addr: u64) -> R<u128> {
    let mut b = [0u8; 16];
    bus.load(addr, &mut b).map_err(pf)?;
    Ok(u128::from_le_bytes(b))
}

pub(crate) fn store128<B: Bus>(bus: &mut B, addr: u64, v: u128) -> R<()> {
    bus.store(addr, &v.to_le_bytes()).map_err(pf)
}

fn read<B: Bus>(c: &Cpu, bus: &mut B, i: &Insn, loc: Loc, size: u8) -> R<u64> {
    match loc {
        Loc::Reg(r) => Ok(get_reg(c, r, size, i.rex != 0)),
        Loc::Mem(a) => load(bus, a, size),
    }
}

fn write<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, loc: Loc, size: u8, v: u64) -> R<()> {
    match loc {
        Loc::Reg(r) => {
            set_reg(c, r, size, v, i.rex != 0);
            Ok(())
        }
        Loc::Mem(a) => store(bus, a, size, v),
    }
}

/// Read-modify-write of `loc` with `f`; atomic (a compare-and-exchange
/// loop) when `locked`. Returns (old, new).
fn rmw<B: Bus>(
    c: &mut Cpu,
    bus: &mut B,
    i: &Insn,
    loc: Loc,
    size: u8,
    locked: bool,
    f: impl Fn(u64) -> u64,
) -> R<(u64, u64)> {
    match loc {
        Loc::Mem(a) if locked => loop {
            let old = load(bus, a, size)?;
            let new = f(old) & mask(size);
            let found = bus.cmpxchg(a, size, u128::from(old), u128::from(new)).map_err(pf)?;
            if found == u128::from(old) {
                return Ok((old, new));
            }
        },
        _ => {
            let old = read(c, bus, i, loc, size)?;
            let new = f(old) & mask(size);
            write(c, bus, i, loc, size, new)?;
            Ok((old, new))
        }
    }
}

/// The byte/word/dword/qword size of an instruction whose low opcode bit
/// chooses 8 bits.
fn bsize(i: &Insn) -> u8 {
    if i.op & 1 == 0 { 1 } else { i.osize() }
}

/// LOCK is allowed only on these with a memory destination (SDM LOCK).
fn check_lock(i: &Insn, lockable: bool) -> R<bool> {
    if i.pfx & LOCK == 0 {
        return Ok(false);
    }
    if lockable && i.mem.is_some() { Ok(true) } else { Err(ud()) }
}

// ---- stack ---------------------------------------------------------------

/// The stack pointer moved by `delta`: rsp, or in compatibility mode esp
/// (32 bits, wrapping; the register zero-extended as a 32-bit write
/// leaves it).
pub(crate) fn sp_plus(c: &Cpu, delta: u64) -> u64 {
    let sp = c.gpr[RSP].wrapping_add(delta);
    if c.compat() { sp & 0xffff_ffff } else { sp }
}

pub(crate) fn push<B: Bus>(c: &mut Cpu, bus: &mut B, size: u8, v: u64) -> R<()> {
    let sp = sp_plus(c, 0u64.wrapping_sub(u64::from(size)));
    store(bus, sp, size, v)?;
    c.gpr[RSP] = sp;
    Ok(())
}

pub(crate) fn pop<B: Bus>(c: &mut Cpu, bus: &mut B, size: u8) -> R<u64> {
    let v = load(bus, sp_plus(c, 0), size)?;
    c.gpr[RSP] = sp_plus(c, u64::from(size));
    Ok(v)
}

/// A far transfer's new code segment (far CALL, JMP, RET, IRET): 64-bit
/// user code (0x33) or 32-bit (0x23), the two Windows has; any other is
/// #GP with the selector (as a non-code or kernel descriptor would be).
pub(crate) fn far_to(c: &mut Cpu, selector: u64) -> R<()> {
    let sel = selector & 0xffff;
    match sel as u16 {
        crate::cpu::CS64 | crate::cpu::CS32 => {
            c.cs = sel as u16;
            Ok(())
        }
        _ => Err(fault(GP, sel & 0xfffc)),
    }
}

/// A relative branch's target: of the operand size in compatibility mode
/// (16 bits with 66); 64-bit mode's ignore 66 (rel32, Intel's behaviour).
fn rel(i: &Insn, next: u64) -> u64 {
    let t = next.wrapping_add(i.imm);
    if !i.m32 {
        t
    } else if i.pfx & decode::OPSIZE != 0 {
        t & 0xffff
    } else {
        t & 0xffff_ffff
    }
}

/// The selector a segment register reads as (MOV r/m, Sreg; PUSH Sreg):
/// Windows' user selectors (ES, CS, SS, DS, FS, GS), CS the mode's.
fn selector(c: &Cpu, sreg: u8) -> Option<u64> {
    Some(match sreg {
        1 => u64::from(c.cs),
        4 => 0x53,
        0 | 2 | 3 | 5 => 0x2b,
        _ => return None,
    })
}

/// Loading segment register `sreg` (MOV Sreg, POP Sreg): the interpreter
/// keeps no descriptors, so only the selector it already reads as (or a
/// null one in a data segment register, which 32-bit code may load) is
/// taken; CS is #UD, anything else #GP with the selector.
fn load_selector(c: &Cpu, sreg: u8, v: u64) -> R<()> {
    let v = v & 0xffff;
    match sreg {
        1 | 6 | 7 => Err(ud()),
        2 if v == 0x2b => Ok(()),
        0 | 3 | 4 | 5 if v == 0 || Some(v) == selector(c, sreg) => Ok(()),
        _ => Err(fault(GP, v & 0xfffc)),
    }
}

// ---- ALU -----------------------------------------------------------------

/// The eight ALU operations (00-3F, group 1): add, or, adc, sbb, and,
/// sub, xor, cmp.
fn alu_value(op: u8, a: u64, b: u64, cin: u64) -> u64 {
    match op {
        0 => a.wrapping_add(b),
        1 => a | b,
        2 => a.wrapping_add(b).wrapping_add(cin),
        3 => a.wrapping_sub(b).wrapping_sub(cin),
        4 => a & b,
        5 | 7 => a.wrapping_sub(b),
        _ => a ^ b,
    }
}

fn alu_flags(c: &mut Cpu, op: u8, size: u8, a: u64, b: u64, res: u64, cin: u64) {
    let f = &mut c.flags;
    match op {
        0 => f.set(Op::Add, size, a, b, res),
        2 => f.set_carry(Op::Adc, size, a, b, res, cin != 0),
        3 => f.set_carry(Op::Sbb, size, a, b, res, cin != 0),
        5 | 7 => f.set(Op::Sub, size, a, b, res),
        _ => f.set(Op::Logic, size, a, b, res),
    }
}

/// `op` on `loc` with `b` (the flags set, the result written unless CMP).
fn alu<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, op: u8, loc: Loc, size: u8, b: u64) -> R<()> {
    let b = b & mask(size);
    let cin = u64::from(c.flags.cf());
    let (a, res) = if op == 7 {
        check_lock(i, false)?;
        let a = read(c, bus, i, loc, size)?;
        (a, alu_value(op, a, b, cin) & mask(size))
    } else {
        let locked = check_lock(i, true)?;
        rmw(c, bus, i, loc, size, locked, |a| alu_value(op, a, b, cin))?
    };
    alu_flags(c, op, size, a, b, res, cin);
    Ok(())
}

fn status_bits(c: &Cpu) -> u64 {
    c.flags.get()
}

/// Sets the status flags from explicit bits (`which` of them).
fn put_status(c: &mut Cpu, which: u64, value: u64) {
    c.flags.put_status(which, value);
}

fn szp(size: u8, res: u64) -> u64 {
    let res = res & mask(size);
    (if res == 0 { ZF } else { 0 })
        | (if res & sign(size) != 0 { SF } else { 0 })
        | (if (res as u8).count_ones().is_multiple_of(2) { FLAG_PF } else { 0 })
}

/// Shifts and rotates (group 2): `op` is ModRM.reg.
fn shift(c: &mut Cpu, op: u8, size: u8, a: u64, count: u64) -> u64 {
    let bits = u32::from(size) * 8;
    let count = (count & if size == 8 { 0x3f } else { 0x1f }) as u32;
    let m = mask(size);
    let a = a & m;
    if count == 0 {
        return a;
    }
    let top = |v: u64| v & sign(size) != 0;
    let cf_now = c.flags.cf();
    match op {
        0 | 1 => {
            // ROL / ROR: by the count modulo the width; CF and OF only.
            let n = count % bits;
            let res = if op == 0 {
                if n == 0 { a } else { ((a << n) | (a >> (bits - n))) & m }
            } else if n == 0 {
                a
            } else {
                ((a >> n) | (a << (bits - n))) & m
            };
            let cf = if op == 0 { res & 1 != 0 } else { top(res) };
            let of =
                if op == 0 { top(res) != cf } else { top(res) != (res & (sign(size) >> 1) != 0) };
            put_status(c, CF | OF, u64::from(cf) | if of { OF } else { 0 });
            res
        }
        2 | 3 => {
            // RCL / RCR: through CF, by the count modulo width + 1.
            let n = count % (bits + 1);
            let mut v = a;
            let mut cf = cf_now;
            for _ in 0..n {
                if op == 2 {
                    let out = top(v);
                    v = ((v << 1) | u64::from(cf)) & m;
                    cf = out;
                } else {
                    let out = v & 1 != 0;
                    v = (v >> 1) | if cf { sign(size) } else { 0 };
                    cf = out;
                }
            }
            let of = if op == 2 { top(v) != cf } else { top(v) != (v & (sign(size) >> 1) != 0) };
            if n != 0 {
                put_status(c, CF | OF, u64::from(cf) | if of { OF } else { 0 });
            }
            v
        }
        4 | 6 => {
            // SHL (SAL).
            let res = if count >= bits { 0 } else { (a << count) & m };
            let cf = count <= bits && (a >> (bits - count)) & 1 != 0;
            let of = top(res) != cf;
            put_status(
                c,
                CF | OF | flags::STATUS,
                szp(size, res) | u64::from(cf) | if of { OF } else { 0 },
            );
            res
        }
        5 => {
            let res = if count >= bits { 0 } else { a >> count };
            let cf = count <= bits && (a >> (count - 1)) & 1 != 0;
            let of = top(a);
            put_status(c, flags::STATUS, szp(size, res) | u64::from(cf) | if of { OF } else { 0 });
            res
        }
        _ => {
            // SAR.
            let sa = ((a << (64 - bits)) as i64) >> (64 - bits);
            let n = count.min(bits - 1);
            let res = ((sa >> n) as u64) & m;
            let cf = if count >= bits { top(a) } else { (sa >> (count - 1)) & 1 != 0 };
            put_status(c, flags::STATUS, szp(size, res) | u64::from(cf));
            res
        }
    }
}

/// SHLD/SHRD: `dst` shifted by `count` with bits from `src`.
fn double_shift(c: &mut Cpu, left: bool, size: u8, dst: u64, src: u64, count: u64) -> u64 {
    let bits = u32::from(size) * 8;
    let count = (count & if size == 8 { 0x3f } else { 0x1f }) as u32;
    let m = mask(size);
    let (dst, src) = (dst & m, src & m);
    if count == 0 {
        return dst;
    }
    // A count beyond the width is undefined for 16 bits: take the
    // concatenation as far as it goes (masked in the oracle).
    let wide: u128 = if left {
        (u128::from(dst) << bits) | u128::from(src)
    } else {
        (u128::from(src) << bits) | u128::from(dst)
    };
    let (res, cf) = if left {
        let shifted = wide << count;
        (((shifted >> bits) as u64) & m, (wide >> (2 * bits - count)) & 1 != 0)
    } else {
        let shifted = wide >> count;
        ((shifted as u64) & m, (wide >> (count - 1)) & 1 != 0)
    };
    let of = (res & sign(size) != 0) != (dst & sign(size) != 0);
    put_status(c, flags::STATUS, szp(size, res) | u64::from(cf) | if of { OF } else { 0 });
    res
}

// ---- the instructions ------------------------------------------------------

#[allow(clippy::too_many_lines)]
fn exec<B: Bus>(
    c: &mut Cpu,
    bus: &mut B,
    i: &Insn,
    next: u64,
    code: &[u8; MAX_LEN],
    iterations: &mut u64,
) -> R<Step> {
    match i.map {
        Map::Primary => {}
        Map::M0F => return exec_0f(c, bus, i, next, code, iterations),
        Map::M0F38 | Map::M0F3A => return crate::sse::exec_3byte(c, bus, i, next, code),
        Map::Vex => return Err(unimplemented(code, i.len)),
    }
    let op = i.op;
    let rex = i.rex != 0;
    match op {
        // ALU: Eb,Gb / Ev,Gv / Gb,Eb / Gv,Ev / AL,Ib / rAX,Iz.
        0x00..=0x3f if op & 7 < 6 => {
            let alu_op = op >> 3;
            let size = bsize(i);
            match op & 7 {
                0 | 1 => {
                    let b = get_reg(c, i.reg(), size, rex);
                    let loc = rm_loc(c, i, next);
                    alu(c, bus, i, alu_op, loc, size, b)?;
                }
                2 | 3 => {
                    check_lock(i, false)?;
                    let b = read(c, bus, i, rm_loc(c, i, next), size)?;
                    alu(c, bus, i, alu_op, Loc::Reg(i.reg()), size, b)?;
                }
                _ => {
                    check_lock(i, false)?;
                    alu(c, bus, i, alu_op, Loc::Reg(RAX as u8), size, i.imm)?;
                }
            }
        }
        // Compatibility mode: PUSH ES, CS, SS, DS.
        0x06 | 0x0e | 0x16 | 0x1e => {
            let v = selector(c, op >> 3).unwrap_or(0);
            push(c, bus, i.osize64(), v)?;
        }
        // POP ES, SS, DS.
        0x07 | 0x17 | 0x1f => {
            let size = i.osize64();
            let v = load(bus, sp_plus(c, 0), size)?;
            load_selector(c, op >> 3, v)?;
            c.gpr[RSP] = sp_plus(c, u64::from(size));
        }
        // INC/DEC r16/r32 (compatibility mode: 64-bit mode's REX).
        0x40..=0x4f => {
            let size = i.osize();
            let r = op & 7;
            let a = get_reg(c, r, size, true);
            let res = if op < 0x48 { a.wrapping_add(1) } else { a.wrapping_sub(1) } & mask(size);
            set_reg(c, r, size, res, true);
            let cf = c.flags.cf();
            let kind = if op < 0x48 { Op::Inc } else { Op::Dec };
            c.flags.set_carry(kind, size, a, 1, res, cf);
        }
        0x50..=0x57 => {
            let size = i.osize64();
            let v = c.gpr[usize::from(i.op_reg())];
            push(c, bus, size, v)?;
        }
        0x58..=0x5f => {
            let size = i.osize64();
            let v = pop(c, bus, size)?;
            set_reg(c, i.op_reg(), size, v, true);
        }
        // PUSHA/PUSHAD: eax, ecx, edx, ebx, the original esp, ebp, esi,
        // edi, as one store (all of it or nothing).
        0x60 => {
            let size = i.osize();
            let n = usize::from(size);
            let sp = sp_plus(c, 0u64.wrapping_sub(8 * u64::from(size)));
            let mut b = [0u8; 32];
            for (k, r) in (0..8).rev().enumerate() {
                b[k * n..(k + 1) * n].copy_from_slice(&c.gpr[r].to_le_bytes()[..n]);
            }
            bus.store(sp, &b[..8 * n]).map_err(pf)?;
            c.gpr[RSP] = sp;
        }
        // POPA/POPAD: the same order back, the saved esp skipped.
        0x61 => {
            let size = i.osize();
            let n = usize::from(size);
            let mut b = [0u8; 32];
            bus.load(sp_plus(c, 0), &mut b[..8 * n]).map_err(pf)?;
            for (k, r) in (0..8).rev().enumerate() {
                if r != RSP {
                    let mut w = [0u8; 8];
                    w[..n].copy_from_slice(&b[k * n..(k + 1) * n]);
                    set_reg(c, r as u8, size, u64::from_le_bytes(w), true);
                }
            }
            c.gpr[RSP] = sp_plus(c, 8 * u64::from(size));
        }
        0x63 if i.m32 => return Err(unimplemented(code, i.len)), // ARPL
        0x63 => {
            // MOVSXD.
            let size = i.osize();
            let v = read(c, bus, i, rm_loc(c, i, next), 4.min(size))?;
            let v = if size == 8 { v as u32 as i32 as i64 as u64 } else { v };
            set_reg(c, i.reg(), size, v, rex);
        }
        0x68 | 0x6a => push(c, bus, i.osize64(), i.imm)?,
        0x69 | 0x6b => {
            let size = i.osize();
            let a = read(c, bus, i, rm_loc(c, i, next), size)?;
            let res = imul2(c, size, a, i.imm);
            set_reg(c, i.reg(), size, res, rex);
        }
        0x70..=0x7f => {
            if c.flags.cond(op & 0xf) {
                return Ok(Step::Jump(rel(i, next)));
            }
        }
        // 82: 80's alias in compatibility mode.
        0x80..=0x83 => {
            let size = if op & 1 == 0 { 1 } else { i.osize() };
            let loc = rm_loc(c, i, next);
            alu(c, bus, i, i.ext(), loc, size, i.imm)?;
        }
        0x84 | 0x85 => {
            check_lock(i, false)?;
            let size = bsize(i);
            let a = read(c, bus, i, rm_loc(c, i, next), size)?;
            let b = get_reg(c, i.reg(), size, rex);
            c.flags.set(Op::Logic, size, a, b, a & b);
        }
        0x86 | 0x87 => {
            // XCHG: with memory, always locked.
            let size = bsize(i);
            let loc = rm_loc(c, i, next);
            let r = get_reg(c, i.reg(), size, rex);
            let (old, _) = rmw(c, bus, i, loc, size, i.mem.is_some(), |_| r)?;
            set_reg(c, i.reg(), size, old, rex);
        }
        0x88..=0x8b => {
            check_lock(i, false)?;
            let size = bsize(i);
            let loc = rm_loc(c, i, next);
            if op < 0x8a {
                let v = get_reg(c, i.reg(), size, rex);
                write(c, bus, i, loc, size, v)?;
            } else {
                let v = read(c, bus, i, loc, size)?;
                set_reg(c, i.reg(), size, v, rex);
            }
        }
        0x8c => {
            // MOV r/m, Sreg: user mode's selectors (es, cs, ss, ds, fs, gs).
            let Some(sel) = selector(c, i.ext()) else { return Err(ud()) };
            let size = if i.mem.is_some() { 2 } else { i.osize() };
            write(c, bus, i, rm_loc(c, i, next), size, sel)?;
        }
        0x8d => {
            check_lock(i, false)?;
            if i.mem.is_none() {
                return Err(ud());
            }
            // LEA: the address without a segment base.
            let a = offset(c, i, next);
            set_reg(c, i.reg(), i.osize(), a, rex);
        }
        0x8e => {
            // MOV Sreg, r/m16.
            let v = read(c, bus, i, rm_loc(c, i, next), 2)?;
            load_selector(c, i.ext(), v)?;
        }
        0x8f => {
            if i.ext() != 0 {
                return Err(ud());
            }
            let size = i.osize64();
            let v = load(bus, sp_plus(c, 0), size)?;
            let sp = c.gpr[RSP];
            // The destination's address is computed after RSP moved.
            c.gpr[RSP] = sp_plus(c, u64::from(size));
            let loc = rm_loc(c, i, next);
            if let Err(e) = write(c, bus, i, loc, size, v) {
                c.gpr[RSP] = sp;
                return Err(e);
            }
        }
        // CALL far ptr16:16/32 (compatibility mode): CS, then the return
        // offset, pushed (as one store).
        0x9a => {
            let size = i.osize64();
            let n = usize::from(size);
            let sp = sp_plus(c, 0u64.wrapping_sub(2 * u64::from(size)));
            let mut b = [0u8; 8];
            b[..n].copy_from_slice(&next.to_le_bytes()[..n]);
            b[n..2 * n].copy_from_slice(&u64::from(c.cs).to_le_bytes()[..n]);
            far_check(i.imm >> 32)?;
            bus.store(sp, &b[..2 * n]).map_err(pf)?;
            c.gpr[RSP] = sp;
            far_to(c, i.imm >> 32)?;
            return Ok(Step::Jump(i.imm & 0xffff_ffff));
        }
        // JMP far ptr16:16/32.
        0xea => {
            far_to(c, i.imm >> 32)?;
            return Ok(Step::Jump(i.imm & 0xffff_ffff));
        }
        0x90 if i.rex & 1 == 0 => {
            // NOP, PAUSE (F3 90).
        }
        0x90..=0x97 => {
            let size = i.osize();
            let r = i.op_reg();
            let a = get_reg(c, r, size, true);
            let b = get_reg(c, RAX as u8, size, true);
            set_reg(c, r, size, b, true);
            set_reg(c, RAX as u8, size, a, true);
        }
        0x98 => {
            let v = c.gpr[RAX];
            match i.osize() {
                2 => set_reg(c, RAX as u8, 2, v as u8 as i8 as u64, true),
                4 => set_reg(c, RAX as u8, 4, v as u16 as i16 as u64, true),
                _ => c.gpr[RAX] = v as u32 as i32 as i64 as u64,
            }
        }
        0x99 => {
            let size = i.osize();
            let neg = c.gpr[RAX] & sign(size) != 0;
            set_reg(c, RDX as u8, size, if neg { u64::MAX } else { 0 }, true);
        }
        // WAIT: #MF for a pending unmasked x87 exception.
        0x9b => crate::x87::wait(c)?,
        0x9c => {
            // PUSHF: VM and RF read as 0.
            let f = status_bits(c) & !((1 << 16) | (1 << 17));
            push(c, bus, i.osize64(), f)?;
        }
        0x9d => {
            let size = i.osize64();
            let v = pop(c, bus, size)?;
            let writable = flags::USER_WRITABLE & mask(size);
            let now = c.flags.get();
            c.flags.put((now & !writable) | (v & writable));
        }
        0x9e => {
            // SAHF.
            let ah = (c.gpr[RAX] >> 8) & 0xff;
            put_status(c, CF | FLAG_PF | AF | ZF | SF, ah);
        }
        0x9f => {
            let f = c.flags.get() & 0xff;
            set_reg(c, 4, 1, (f & (CF | FLAG_PF | AF | ZF | SF)) | 2, false);
        }
        0xd6 => {
            // SALC (32-bit only; the decoder refuses it in 64-bit mode).
            set_reg(c, 0, 1, if c.flags.cf() { 0xff } else { 0 }, false);
        }
        0xa0..=0xa3 => {
            let size = bsize(i);
            // The offset is of the address size (the decoder's).
            let a = lin(i, seg_base(c, i).wrapping_add(i.imm));
            if op < 0xa2 {
                let v = load(bus, a, size)?;
                set_reg(c, RAX as u8, size, v, true);
            } else {
                store(bus, a, size, c.gpr[RAX])?;
            }
        }
        0xa4..=0xa7 | 0xaa..=0xaf => return string(c, bus, i, iterations),
        0xa8 | 0xa9 => {
            let size = bsize(i);
            let a = get_reg(c, RAX as u8, size, true);
            c.flags.set(Op::Logic, size, a, i.imm, a & i.imm);
        }
        0xb0..=0xb7 => set_reg(c, i.op_reg(), 1, i.imm, rex),
        0xb8..=0xbf => set_reg(c, i.op_reg(), i.osize(), i.imm, true),
        0xc0 | 0xc1 | 0xd0..=0xd3 => {
            let size = bsize(i);
            let count = match op {
                0xc0 | 0xc1 => i.imm,
                0xd0 | 0xd1 => 1,
                _ => c.gpr[RCX] & 0xff,
            };
            let loc = rm_loc(c, i, next);
            let a = read(c, bus, i, loc, size)?;
            let saved = c.flags;
            let res = shift(c, i.ext(), size, a, count);
            if let Err(e) = write(c, bus, i, loc, size, res) {
                c.flags = saved;
                return Err(e);
            }
        }
        0xc2 | 0xc3 => {
            let size = i.osize64();
            let target = load(bus, sp_plus(c, 0), size)?;
            let pops = if op == 0xc2 { i.imm } else { 0 };
            c.gpr[RSP] = sp_plus(c, u64::from(size).wrapping_add(pops));
            return Ok(Step::Jump(target));
        }
        // RETF (imm16): the offset, then CS (each of the operand size: 32
        // bits by default in both modes, 64 with REX.W), then imm16 more
        // bytes of the stack. gala's wow64.dll leaves 32-bit code so.
        0xca | 0xcb => {
            let size = i.osize();
            let n = usize::from(size);
            let mut b = [0u8; 16];
            bus.load(sp_plus(c, 0), &mut b[..2 * n]).map_err(pf)?;
            let word = |at: usize| {
                let mut w = [0u8; 8];
                w[..n].copy_from_slice(&b[at..at + n]);
                u64::from_le_bytes(w)
            };
            let (target, cs) = (word(0), word(n));
            let pops = if op == 0xca { i.imm } else { 0 };
            far_check(cs)?;
            c.gpr[RSP] = sp_plus(c, (2 * u64::from(size)).wrapping_add(pops));
            far_to(c, cs)?;
            return Ok(Step::Jump(target & mask(size)));
        }
        0xc6 | 0xc7 => {
            if i.ext() != 0 {
                // XABORT/XBEGIN: no RTM in the profile.
                return Err(ud());
            }
            let size = bsize(i);
            write(c, bus, i, rm_loc(c, i, next), size, i.imm)?;
        }
        0xc8 => {
            let size = i.osize64();
            let level = i.imm2 & 31;
            let rbp = c.gpr[RBP];
            let sp0 = c.gpr[RSP];
            push(c, bus, size, rbp)?;
            let frame = c.gpr[RSP];
            let mut bp = rbp;
            for _ in 1..level {
                bp = lin(i, bp.wrapping_sub(u64::from(size)));
                let v = match load(bus, bp, size) {
                    Ok(v) => v,
                    Err(e) => {
                        c.gpr[RSP] = sp0;
                        return Err(e);
                    }
                };
                if let Err(e) = push(c, bus, size, v) {
                    c.gpr[RSP] = sp0;
                    return Err(e);
                }
            }
            if level > 0
                && let Err(e) = push(c, bus, size, frame)
            {
                c.gpr[RSP] = sp0;
                return Err(e);
            }
            set_reg(c, RBP as u8, size, frame, true);
            c.gpr[RSP] = sp_plus(c, 0u64.wrapping_sub(i.imm));
        }
        0xc9 => {
            let size = i.osize64();
            let bp = lin(i, c.gpr[RBP]);
            let v = load(bus, bp, size)?;
            c.gpr[RSP] = lin(i, bp.wrapping_add(u64::from(size)));
            set_reg(c, RBP as u8, size, v, true);
        }
        0xcc => {
            c.rip = next;
            return Err(fault(BP, 0));
        }
        0xcd => {
            if i.imm & 0xff == 3 {
                c.rip = next;
                return Err(fault(BP, 0));
            }
            // Other vectors' gates are not user-accessible: #GP with the
            // vector in the error code (IDT, EXT=0).
            return Err(fault(GP, ((i.imm & 0xff) << 3) | 2));
        }
        // IRET in 32-bit code: no far return to another privilege level
        // or mode is modelled (a WOW64 program has none to make).
        0xcf if i.m32 => return Err(unimplemented(code, i.len)),
        0xcf => {
            // IRET in 64-bit mode (IRETQ with REX.W, else IRETD's 4-byte
            // slots): rip, cs, rflags, rsp, ss, to 64-bit user code or
            // to 32-bit code (CS 0x23, how wow64.dll enters it).
            let size = if i.rex_w() { 8 } else { 4 };
            let sp = c.gpr[RSP];
            let mut v = [0u64; 5];
            for (k, slot) in v.iter_mut().enumerate() {
                *slot = load(bus, sp.wrapping_add(u64::from(size) * k as u64), size)?;
            }
            far_check(v[1])?;
            let now = c.flags.get();
            c.flags.put((now & !flags::USER_WRITABLE) | (v[2] & flags::USER_WRITABLE));
            c.gpr[RSP] = v[3];
            far_to(c, v[1])?;
            return Ok(Step::Jump(v[0]));
        }
        0xd7 => {
            let off = c.gpr[RBX_INDEX].wrapping_add(c.gpr[RAX] & 0xff) & amask(i);
            let a = lin(i, seg_base(c, i).wrapping_add(off));
            let v = load(bus, a, 1)?;
            set_reg(c, RAX as u8, 1, v, true);
        }
        0xd8..=0xdf => return crate::x87::exec(c, bus, i, next, code),
        0xe0..=0xe3 => {
            // The counter is of the address size (rCX, ECX, or CX).
            let cm = amask(i);
            let taken = if op == 0xe3 {
                c.gpr[RCX] & cm == 0
            } else {
                let n = c.gpr[RCX].wrapping_sub(1) & cm;
                set_reg(c, RCX as u8, i.asize(), n, true);
                n != 0
                    && match op {
                        0xe0 => !c.flags.zf(),
                        0xe1 => c.flags.zf(),
                        _ => true,
                    }
            };
            if taken {
                return Ok(Step::Jump(rel(i, next)));
            }
        }
        0xe8 => {
            // 64-bit mode: 8 bytes whatever 66 says (Intel's behaviour).
            let size = if i.m32 { i.osize64() } else { 8 };
            push(c, bus, size, next)?;
            return Ok(Step::Jump(rel(i, next)));
        }
        0xe9 | 0xeb => return Ok(Step::Jump(rel(i, next))),
        // IN, OUT, INS, OUTS, HLT, CLI, STI: privileged at IOPL 0.
        0x6c..=0x6f | 0xe4..=0xe7 | 0xec..=0xef | 0xf4 | 0xfa | 0xfb => return Err(gp0()),
        0xf1 => {
            c.rip = next;
            return Err(fault(DB, 0));
        }
        0xf5 => {
            let cf = c.flags.cf();
            put_status(c, CF, u64::from(!cf));
        }
        0xf6 | 0xf7 => return group3(c, bus, i, next),
        0xf8 => put_status(c, CF, 0),
        0xf9 => put_status(c, CF, CF),
        0xfc => c.flags.bits &= !DF,
        0xfd => c.flags.bits |= DF,
        0xfe | 0xff => return group45(c, bus, i, next),
        _ => return Err(unimplemented(code, i.len)),
    }
    Ok(Step::Next)
}

const RBX_INDEX: usize = crate::cpu::RBX;

fn imul2(c: &mut Cpu, size: u8, a: u64, b: u64) -> u64 {
    let bits = u32::from(size) * 8;
    let sx = |v: u64| (((v << (64 - bits)) as i64) >> (64 - bits)) as i128;
    let full = sx(a) * sx(b);
    let res = (full as u64) & mask(size);
    let overflow = sx(res) != full;
    let of = if overflow { CF | OF } else { 0 };
    put_status(c, flags::STATUS, szp(size, res) | of);
    res
}

/// F6/F7: TEST, NOT, NEG, MUL, IMUL, DIV, IDIV.
fn group3<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, next: u64) -> R<Step> {
    let size = bsize(i);
    let loc = rm_loc(c, i, next);
    let m = mask(size);
    match i.ext() {
        0 | 1 => {
            check_lock(i, false)?;
            let a = read(c, bus, i, loc, size)?;
            c.flags.set(Op::Logic, size, a, i.imm, a & i.imm);
        }
        2 => {
            let locked = check_lock(i, true)?;
            rmw(c, bus, i, loc, size, locked, |a| !a)?;
        }
        3 => {
            let locked = check_lock(i, true)?;
            let (a, res) = rmw(c, bus, i, loc, size, locked, |a| 0u64.wrapping_sub(a))?;
            c.flags.set(Op::Sub, size, 0, a, res);
        }
        op => {
            check_lock(i, false)?;
            let src = read(c, bus, i, loc, size)?;
            let bits = u32::from(size) * 8;
            // The accumulator pair: AX for 8 bits, else rDX:rAX.
            let (lo, hi) = if size == 1 {
                (c.gpr[RAX] & 0xff, (c.gpr[RAX] >> 8) & 0xff)
            } else {
                (c.gpr[RAX] & m, c.gpr[RDX] & m)
            };
            let put = |c: &mut Cpu, lo: u64, hi: u64| {
                if size == 1 {
                    set_reg(c, RAX as u8, 2, (lo & 0xff) | ((hi & 0xff) << 8), true);
                } else {
                    set_reg(c, RAX as u8, size, lo, true);
                    set_reg(c, RDX as u8, size, hi, true);
                }
            };
            let sx = |v: u64| (((v << (64 - bits)) as i64) >> (64 - bits)) as i128;
            match op {
                4 => {
                    let full = u128::from(lo) * u128::from(src);
                    let rlo = (full as u64) & m;
                    let rhi = ((full >> bits) as u64) & m;
                    put(c, rlo, rhi);
                    let of = if rhi != 0 { CF | OF } else { 0 };
                    put_status(c, flags::STATUS, szp(size, rlo) | of);
                }
                5 => {
                    let full = sx(lo) * sx(src);
                    let rlo = (full as u64) & m;
                    let rhi = ((full >> bits) as u64) & m;
                    put(c, rlo, rhi);
                    let of = if sx(rlo) != full { CF | OF } else { 0 };
                    put_status(c, flags::STATUS, szp(size, rlo) | of);
                }
                6 => {
                    if src == 0 {
                        return Err(fault(DE, 0));
                    }
                    let dividend = (u128::from(hi) << bits) | u128::from(lo);
                    let q = dividend / u128::from(src);
                    if q > u128::from(m) {
                        return Err(fault(DE, 0));
                    }
                    let r = dividend % u128::from(src);
                    put(c, q as u64, r as u64);
                }
                _ => {
                    if src == 0 {
                        return Err(fault(DE, 0));
                    }
                    let dividend = ((u128::from(hi) << bits) | u128::from(lo)) as i128;
                    let dividend = (dividend << (128 - 2 * bits)) >> (128 - 2 * bits);
                    let d = sx(src);
                    let q = dividend.wrapping_div(d);
                    let r = dividend.wrapping_rem(d);
                    let min = -(1i128 << (bits - 1));
                    let max = (1i128 << (bits - 1)) - 1;
                    if q < min || q > max {
                        return Err(fault(DE, 0));
                    }
                    put(c, q as u64 & m, r as u64 & m);
                }
            }
        }
    }
    Ok(Step::Next)
}

/// FE/FF: INC, DEC, CALL, JMP (near and far), PUSH.
fn group45<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, next: u64) -> R<Step> {
    let ext = i.ext();
    if i.op == 0xfe && ext > 1 {
        return Err(ud());
    }
    let loc = rm_loc(c, i, next);
    match ext {
        0 | 1 => {
            let size = bsize(i);
            let locked = check_lock(i, true)?;
            let cf = u64::from(c.flags.cf());
            let (a, res) = rmw(c, bus, i, loc, size, locked, |a| {
                if ext == 0 { a.wrapping_add(1) } else { a.wrapping_sub(1) }
            })?;
            let op = if ext == 0 { Op::Inc } else { Op::Dec };
            c.flags.set_carry(op, size, a, 1, res, cf != 0);
        }
        2 | 4 => {
            check_lock(i, false)?;
            let size = if i.m32 { i.osize64() } else { 8 };
            let target = read(c, bus, i, loc, size)?;
            if ext == 2 {
                push(c, bus, size, next)?;
            }
            return Ok(Step::Jump(target));
        }
        // CALL/JMP far m16:16/32/64: the offset, then the selector.
        3 | 5 => {
            check_lock(i, false)?;
            let Loc::Mem(a) = loc else { return Err(ud()) };
            let size = i.osize();
            let target = load(bus, a, size)?;
            let cs = load(bus, lin(i, a.wrapping_add(u64::from(size))), 2)?;
            far_check(cs)?;
            if ext == 3 {
                let n = usize::from(size);
                let sp = sp_plus(c, 0u64.wrapping_sub(2 * u64::from(size)));
                let mut b = [0u8; 16];
                b[..n].copy_from_slice(&next.to_le_bytes()[..n]);
                b[n..2 * n].copy_from_slice(&u64::from(c.cs).to_le_bytes()[..n]);
                bus.store(sp, &b[..2 * n]).map_err(pf)?;
                c.gpr[RSP] = sp;
            }
            far_to(c, cs)?;
            return Ok(Step::Jump(target));
        }
        6 => {
            check_lock(i, false)?;
            let size = i.osize64();
            let v = read(c, bus, i, loc, size)?;
            push(c, bus, size, v)?;
        }
        _ => return Err(ud()),
    }
    Ok(Step::Next)
}

/// MOVS, CMPS, STOS, LODS, SCAS, with REP/REPE/REPNE.
fn string<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, iterations: &mut u64) -> R<Step> {
    let size = bsize(i);
    // rSI, rDI and rCX of the address size (ES's base is 0, the source's
    // segment may be overridden).
    let am = amask(i);
    let step =
        if c.flags.bits & DF != 0 { 0u64.wrapping_sub(u64::from(size)) } else { u64::from(size) };
    let rep = i.rep != 0;
    // CMPS and SCAS stop on their condition (F3: while equal, F2: while
    // not equal); the others ignore which prefix it is.
    let compares = matches!(i.op, 0xa6 | 0xa7 | 0xae | 0xaf);
    let src_base = seg_base(c, i);
    let mut done = 0u64;
    loop {
        if rep && c.gpr[RCX] & am == 0 {
            break;
        }
        // Many at once, where the platform can: what the iterations
        // would do, up to where one could fault.
        if rep && am == u64::MAX && step == u64::from(size) {
            let bytes = c.gpr[RCX].min(REP_CHUNK - done) as usize * usize::from(size);
            let (rsi, rdi) = (c.gpr[RSI], c.gpr[RDI]);
            let moved = match i.op {
                0xa4 | 0xa5 => bus.copy(rdi, src_base.wrapping_add(rsi), bytes, size.into()),
                0xaa | 0xab => bus.fill(rdi, &c.gpr[RAX].to_le_bytes()[..usize::from(size)], bytes),
                _ => 0,
            };
            if moved != 0 {
                c.gpr[RDI] = rdi.wrapping_add(moved as u64);
                if i.op < 0xaa {
                    c.gpr[RSI] = rsi.wrapping_add(moved as u64);
                }
                let n = moved as u64 / u64::from(size);
                c.gpr[RCX] -= n;
                done += n;
                if done >= REP_CHUNK {
                    *iterations = done;
                    return Ok(if c.gpr[RCX] == 0 { Step::Next } else { Step::Stay });
                }
                continue;
            }
        }
        let rsi = c.gpr[RSI] & am;
        let rdi = lin(i, c.gpr[RDI] & am);
        match i.op {
            0xa4 | 0xa5 => {
                let v = load(bus, lin(i, src_base.wrapping_add(rsi)), size)?;
                store(bus, rdi, size, v)?;
                put_index(c, RSI, rsi.wrapping_add(step), am);
                put_index(c, RDI, rdi.wrapping_add(step), am);
            }
            0xa6 | 0xa7 => {
                let a = load(bus, lin(i, src_base.wrapping_add(rsi)), size)?;
                let b = load(bus, rdi, size)?;
                c.flags.set(Op::Sub, size, a, b, a.wrapping_sub(b));
                put_index(c, RSI, rsi.wrapping_add(step), am);
                put_index(c, RDI, rdi.wrapping_add(step), am);
            }
            0xaa | 0xab => {
                store(bus, rdi, size, c.gpr[RAX])?;
                put_index(c, RDI, rdi.wrapping_add(step), am);
            }
            0xac | 0xad => {
                let v = load(bus, lin(i, src_base.wrapping_add(rsi)), size)?;
                set_reg(c, RAX as u8, size, v, true);
                put_index(c, RSI, rsi.wrapping_add(step), am);
            }
            _ => {
                let a = c.gpr[RAX] & mask(size);
                let b = load(bus, rdi, size)?;
                c.flags.set(Op::Sub, size, a, b, a.wrapping_sub(b));
                put_index(c, RDI, rdi.wrapping_add(step), am);
            }
        }
        done += 1;
        if !rep {
            *iterations = 1;
            return Ok(Step::Next);
        }
        put_index(c, RCX, c.gpr[RCX].wrapping_sub(1), am);
        if compares && (c.flags.zf() != (i.rep == 0xf3)) {
            break;
        }
        if done >= REP_CHUNK {
            *iterations = done;
            return Ok(if c.gpr[RCX] & am == 0 { Step::Next } else { Step::Stay });
        }
    }
    *iterations = done.max(1);
    Ok(Step::Next)
}

/// A string instruction's index or counter register moved to `v`, of the
/// address size `am`: a 16-bit one keeps the register's upper bits (a
/// 32-bit one zero-extends, as any 32-bit write).
fn put_index(c: &mut Cpu, r: usize, v: u64, am: u64) {
    c.gpr[r] = if am == 0xffff { (c.gpr[r] & !0xffff) | (v & 0xffff) } else { v & am };
}

/// The checks of a far transfer to `selector` before anything changes:
/// RPL 3 and a code segment `far_to` takes (an instruction that faults
/// leaves no trace).
fn far_check(selector: u64) -> R<()> {
    let sel = selector & 0xffff;
    if sel as u16 == crate::cpu::CS64 || sel as u16 == crate::cpu::CS32 {
        Ok(())
    } else {
        Err(fault(GP, sel & 0xfffc))
    }
}

/// The two-byte map's integer and system instructions; SSE goes to `sse`.
fn exec_0f<B: Bus>(
    c: &mut Cpu,
    bus: &mut B,
    i: &Insn,
    next: u64,
    code: &[u8; MAX_LEN],
    _iterations: &mut u64,
) -> R<Step> {
    let op = i.op;
    let rex = i.rex != 0;
    match op {
        0x05 => {
            check_lock(i, false)?;
            // Intel's processors have no SYSCALL in compatibility mode.
            if i.m32 {
                return Err(ud());
            }
            return Ok(Step::Syscall);
        }
        // PUSH FS, PUSH GS.
        0xa0 | 0xa8 => {
            let v = selector(c, (op >> 3) & 7).unwrap_or(0);
            push(c, bus, i.osize64(), v)?;
        }
        // POP FS, POP GS.
        0xa1 | 0xa9 => {
            let size = i.osize64();
            let v = load(bus, sp_plus(c, 0), size)?;
            load_selector(c, (op >> 3) & 7, v)?;
            c.gpr[RSP] = sp_plus(c, u64::from(size));
        }
        0x0b | 0xb9 | 0xff => return Err(ud()),
        // PREFETCH*, NOP r/m, ENDBR64 and the other hint space.
        0x0d | 0x18..=0x1f => {
            if i.mem.is_none() && op == 0x0d {
                return Err(ud());
            }
        }
        0x01 => match i.modrm {
            // RDTSCP.
            0xf9 => {
                let t = bus.rdtsc();
                c.gpr[RAX] = t & 0xffff_ffff;
                c.gpr[RDX] = t >> 32;
                c.gpr[RCX] = u64::from(bus.tsc_aux());
            }
            _ => return Err(unimplemented(code, i.len)),
        },
        0x31 => {
            let t = bus.rdtsc();
            c.gpr[RAX] = t & 0xffff_ffff;
            c.gpr[RDX] = t >> 32;
        }
        0xa2 => {
            let (a, b, cc, d) = crate::cpuid::query(c.gpr[RAX] as u32, c.gpr[RCX] as u32);
            c.gpr[RAX] = u64::from(a);
            c.gpr[crate::cpu::RBX] = u64::from(b);
            c.gpr[RCX] = u64::from(cc);
            c.gpr[RDX] = u64::from(d);
        }
        0x40..=0x4f => {
            check_lock(i, false)?;
            let size = i.osize();
            let v = read(c, bus, i, rm_loc(c, i, next), size)?;
            if c.flags.cond(op & 0xf) {
                set_reg(c, i.reg(), size, v, rex);
            } else if size == 4 {
                // A 32-bit CMOV zero-extends even when it does not move.
                let r = usize::from(i.reg());
                c.gpr[r] &= 0xffff_ffff;
            }
        }
        0x80..=0x8f => {
            if c.flags.cond(op & 0xf) {
                return Ok(Step::Jump(rel(i, next)));
            }
        }
        0x90..=0x9f => {
            check_lock(i, false)?;
            let v = u64::from(c.flags.cond(op & 0xf));
            write(c, bus, i, rm_loc(c, i, next), 1, v)?;
        }
        0xa3 | 0xab | 0xb3 | 0xbb | 0xba => bit_test(c, bus, i, next)?,
        0xa4 | 0xa5 | 0xac | 0xad => {
            check_lock(i, false)?;
            let size = i.osize();
            let count = if op & 1 == 0 { i.imm } else { c.gpr[RCX] };
            let loc = rm_loc(c, i, next);
            let dst = read(c, bus, i, loc, size)?;
            let src = get_reg(c, i.reg(), size, rex);
            let saved = c.flags;
            let res = double_shift(c, op < 0xa8, size, dst, src, count);
            if let Err(e) = write(c, bus, i, loc, size, res) {
                c.flags = saved;
                return Err(e);
            }
        }
        0xaf => {
            check_lock(i, false)?;
            let size = i.osize();
            let a = read(c, bus, i, rm_loc(c, i, next), size)?;
            let b = get_reg(c, i.reg(), size, rex);
            let res = imul2(c, size, b, a);
            set_reg(c, i.reg(), size, res, rex);
        }
        0xb0 | 0xb1 => {
            // CMPXCHG: the accumulator is compared; the destination is
            // written either way (with itself when unequal), as the
            // processor's locked cycle does.
            let size = bsize(i);
            let locked = check_lock(i, true)?;
            let loc = rm_loc(c, i, next);
            let acc = get_reg(c, RAX as u8, size, true);
            let src = get_reg(c, i.reg(), size, rex);
            let old = match loc {
                Loc::Mem(a) if locked => {
                    bus.cmpxchg(a, size, u128::from(acc), u128::from(src)).map_err(pf)? as u64
                }
                _ => {
                    let (old, _) =
                        rmw(c, bus, i, loc, size, false, |v| if v == acc { src } else { v })?;
                    old
                }
            };
            c.flags.set(Op::Sub, size, acc, old, acc.wrapping_sub(old));
            if old != acc {
                set_reg(c, RAX as u8, size, old, true);
            }
        }
        0xb6 | 0xb7 | 0xbe | 0xbf => {
            check_lock(i, false)?;
            let from = if op & 1 == 0 { 1 } else { 2 };
            let v = read(c, bus, i, rm_loc(c, i, next), from)?;
            let v = if op >= 0xbe {
                let bits = u32::from(from) * 8;
                (((v << (64 - bits)) as i64) >> (64 - bits)) as u64
            } else {
                v
            };
            set_reg(c, i.reg(), i.osize(), v, rex);
        }
        0xb8 if i.rep == 0xf3 => {
            check_lock(i, false)?;
            let size = i.osize();
            let v = read(c, bus, i, rm_loc(c, i, next), size)?;
            put_status(c, flags::STATUS, if v == 0 { ZF } else { 0 });
            set_reg(c, i.reg(), size, u64::from(v.count_ones()), rex);
        }
        0xbc | 0xbd => {
            // BSF/BSR (also with F3: the profile has no TZCNT/LZCNT, and
            // a processor without them runs F3 0F BC/BD as BSF/BSR).
            check_lock(i, false)?;
            let size = i.osize();
            let v = read(c, bus, i, rm_loc(c, i, next), size)?;
            if v == 0 {
                // The destination is left unchanged (AMD documents it,
                // Intel processors do it).
                put_status(c, ZF, ZF);
            } else {
                let n = if op == 0xbc { v.trailing_zeros() } else { 63 - v.leading_zeros() };
                put_status(c, flags::STATUS, 0);
                set_reg(c, i.reg(), size, u64::from(n), rex);
            }
        }
        0xc0 | 0xc1 => {
            let size = bsize(i);
            let locked = check_lock(i, true)?;
            let loc = rm_loc(c, i, next);
            let src = get_reg(c, i.reg(), size, rex);
            let (old, res) = rmw(c, bus, i, loc, size, locked, |v| v.wrapping_add(src))?;
            // A register destination that is also the source keeps the
            // sum (the old value goes to the source first).
            set_reg(c, i.reg(), size, old, rex);
            if let Loc::Reg(r) = loc {
                set_reg(c, r, size, res, rex);
            }
            c.flags.set(Op::Add, size, old, src, res);
        }
        0xc7 => return group9(c, bus, i, next, code),
        0xc8..=0xcf => {
            let r = usize::from(i.op_reg());
            if i.rex_w() {
                c.gpr[r] = c.gpr[r].swap_bytes();
            } else {
                c.gpr[r] = u64::from((c.gpr[r] as u32).swap_bytes());
            }
        }
        _ => return crate::sse::exec_0f(c, bus, i, next, code),
    }
    Ok(Step::Next)
}

/// BT, BTS, BTR, BTC (register or immediate bit offset).
fn bit_test<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, next: u64) -> R<()> {
    let size = i.osize();
    let bits = u64::from(size) * 8;
    let (kind, offset, from_reg) = if i.op == 0xba {
        if i.ext() < 4 {
            return Err(ud());
        }
        (i.ext() - 4, i.imm & 0xff, false)
    } else {
        ((i.op >> 3) & 3, get_reg(c, i.reg(), size, i.rex != 0), true)
    };
    let mut loc = rm_loc(c, i, next);
    let bit = offset & (bits - 1);
    if let Loc::Mem(a) = loc
        && from_reg
    {
        // A register offset reaches beyond the operand (signed).
        let sb = 64 - bits as u32;
        let signed = ((offset << sb) as i64) >> sb;
        let words = signed.div_euclid(bits as i64);
        loc = Loc::Mem(a.wrapping_add((words * (bits as i64 / 8)) as u64));
    }
    let locked = if kind == 0 { check_lock(i, false)? } else { check_lock(i, true)? };
    let old = if kind == 0 {
        read(c, bus, i, loc, size)?
    } else {
        rmw(c, bus, i, loc, size, locked, |v| match kind {
            1 => v | (1 << bit),
            2 => v & !(1 << bit),
            _ => v ^ (1 << bit),
        })?
        .0
    };
    put_status(c, CF, (old >> bit) & 1);
    Ok(())
}

/// 0F C7: CMPXCHG8B/16B, RDRAND, RDSEED.
fn group9<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, next: u64, code: &[u8; MAX_LEN]) -> R<Step> {
    match (i.ext(), i.mem.is_some()) {
        (1, true) => {
            let wide = i.rex_w();
            check_lock(i, true)?;
            let a = ea(c, i, next);
            if wide && !a.is_multiple_of(16) {
                return Err(gp0());
            }
            let (size, half) = if wide { (16u8, 64) } else { (8u8, 32) };
            let hm = if wide { u64::MAX } else { 0xffff_ffff };
            let expected = (u128::from(c.gpr[RDX] & hm) << half) | u128::from(c.gpr[RAX] & hm);
            let new = (u128::from(c.gpr[crate::cpu::RCX] & hm) << half)
                | u128::from(c.gpr[crate::cpu::RBX] & hm);
            let found = bus.cmpxchg(a, size, expected, new).map_err(pf)?;
            if found == expected {
                put_status(c, ZF, ZF);
            } else {
                put_status(c, ZF, 0);
                let lo = (found as u64) & hm;
                let hi = ((found >> half) as u64) & hm;
                c.gpr[RAX] = lo;
                c.gpr[RDX] = hi;
            }
        }
        (6 | 7, false) => {
            check_lock(i, false)?;
            let size = i.osize();
            match bus.rdrand() {
                Some(v) => {
                    set_reg(c, i.rm(), size, v, true);
                    put_status(c, flags::STATUS, CF);
                }
                None => {
                    set_reg(c, i.rm(), size, 0, true);
                    put_status(c, flags::STATUS, 0);
                }
            }
        }
        _ => return Err(unimplemented(code, i.len)),
    }
    Ok(Step::Next)
}
