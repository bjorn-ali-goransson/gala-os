//! The oracle for the integer instructions and their flags: each case
//! runs natively on the x86-64 host (inline assembly) and in the
//! interpreter, from the same registers and flags, with random and edge
//! operands, and the results must agree. Flags the SDM leaves undefined
//! for a case are masked (`Kind::undefined`). Only on an x86-64 host.
//!
//! The one place in x64emu with `unsafe`: an integration test (a crate of
//! its own) whose `asm!` blocks run single instructions on rax, rcx, rdx
//! and RFLAGS only (ARCHITECTURE "Safety boundary").

#![cfg(target_arch = "x86_64")]
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use x64emu::flags::{AF, CF, OF, STATUS, ZF};
use x64emu::{Bus, Cpu, Exit, MemFault};

/// Flat memory for the interpreter's side: the instruction at `CODE`.
struct Flat(Vec<u8>);
const CODE: u64 = 0x1000;

impl Bus for Flat {
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        let a = addr as usize;
        match self.0.get(a..a + buf.len()) {
            Some(s) => {
                buf.copy_from_slice(s);
                Ok(())
            }
            None => Err(MemFault { addr, present: false, write: false, fetch: false }),
        }
    }
    fn store(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        let a = addr as usize;
        match self.0.get_mut(a..a + data.len()) {
            Some(s) => {
                s.copy_from_slice(data);
                Ok(())
            }
            None => Err(MemFault { addr, present: false, write: true, fetch: false }),
        }
    }
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<MemFault>) {
        let a = addr as usize;
        let n = buf.len().min(self.0.len().saturating_sub(a));
        buf[..n].copy_from_slice(&self.0[a..a + n]);
        (n, None)
    }
    fn cmpxchg(
        &mut self,
        addr: u64,
        size: u8,
        expected: u128,
        new: u128,
    ) -> Result<u128, MemFault> {
        let mut b = [0u8; 16];
        self.load(addr, &mut b[..usize::from(size)])?;
        let old = u128::from_le_bytes(b);
        if old == expected {
            self.store(addr, &new.to_le_bytes()[..usize::from(size)])?;
        }
        Ok(old)
    }
    fn rdtsc(&mut self) -> u64 {
        0
    }
}

/// What a case's flags depend on (which the SDM leaves undefined).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// All six defined (add, sub, inc, neg, cmp, cmpxchg, xadd, popcnt).
    Arith,
    /// AND, OR, XOR, TEST: AF undefined.
    Logic,
    /// SHL/SHR/SAR by CL: nothing if the count is 0; AF undefined; OF
    /// only for 1; CF for SHL/SHR only below the width.
    Shift,
    /// ROL/ROR/RCL/RCR by CL: CF and OF (OF only for a count of 1).
    Rotate,
    /// MUL/IMUL: CF and OF.
    Mul,
    /// DIV/IDIV: no flag defined.
    Div,
    /// BSF/BSR: ZF only (the destination too when the source is 0).
    BitScan,
    /// BT/BTS/BTR/BTC: CF (ZF kept).
    BitTest,
    /// SHLD/SHRD: as shifts; counts above 16 bits' width undefined.
    DoubleShift,
    /// No flags change (SETcc, CMOVcc, MOVSX, BSWAP...) or all defined.
    Exact,
}

struct Case {
    text: &'static str,
    bytes: &'static [u8],
    size: u8,
    kind: Kind,
    native: fn(&mut [u64; 3], &mut u64),
}

macro_rules! case {
    ($text:literal, $size:expr, $kind:expr, [$($b:expr),*]) => {
        Case {
            text: $text,
            bytes: &[$($b),*],
            size: $size,
            kind: $kind,
            native: {
                fn f(r: &mut [u64; 3], flags: &mut u64) {
                    // SAFETY: the instruction reads and writes only rax,
                    // rcx, rdx and RFLAGS (all operands of the block);
                    // the flags pushed and popped around it are the
                    // status flags (no TF, no AC) and the stack is the
                    // block's own (no `nostack`).
                    unsafe {
                        core::arch::asm!(
                            "push {f}", "popfq", $text, "pushfq", "pop {f}",
                            f = inout(reg) *flags,
                            inout("rax") r[0], inout("rcx") r[1], inout("rdx") r[2],
                        )
                    }
                }
                f
            },
        }
    };
}

/// The four sizes of an r/m(rax), r(rcx) instruction with ModRM 0xc8.
macro_rules! alu4 {
    ($b8:literal, $b16:literal, $b32:literal, $b64:literal, $op:expr, $kind:expr) => {
        [
            case!($b8, 1, $kind, [$op, 0xc8]),
            case!($b16, 2, $kind, [0x66, $op + 1, 0xc8]),
            case!($b32, 4, $kind, [$op + 1, 0xc8]),
            case!($b64, 8, $kind, [0x48, $op + 1, 0xc8]),
        ]
    };
}

/// The four sizes of a group instruction on rax (F6/F7, FE/FF, D2/D3...).
macro_rules! grp4 {
    ($b8:literal, $b16:literal, $b32:literal, $b64:literal, $op:expr, $modrm:expr, $kind:expr) => {
        [
            case!($b8, 1, $kind, [$op, $modrm]),
            case!($b16, 2, $kind, [0x66, $op + 1, $modrm]),
            case!($b32, 4, $kind, [$op + 1, $modrm]),
            case!($b64, 8, $kind, [0x48, $op + 1, $modrm]),
        ]
    };
}

/// The three sizes (16, 32, 64) of a 0F instruction.
macro_rules! of3 {
    ($b16:literal, $b32:literal, $b64:literal, [$($p:expr),*], $kind:expr) => {
        [
            case!($b16, 2, $kind, [0x66, $($p),*]),
            case!($b32, 4, $kind, [$($p),*]),
            case!($b64, 8, $kind, [0x48, $($p),*]),
        ]
    };
}

fn cases() -> Vec<Case> {
    use Kind::*;
    let mut v = Vec::new();
    v.extend(alu4!("add al, cl", "add ax, cx", "add eax, ecx", "add rax, rcx", 0x00, Arith));
    v.extend(alu4!("or al, cl", "or ax, cx", "or eax, ecx", "or rax, rcx", 0x08, Logic));
    v.extend(alu4!("adc al, cl", "adc ax, cx", "adc eax, ecx", "adc rax, rcx", 0x10, Arith));
    v.extend(alu4!("sbb al, cl", "sbb ax, cx", "sbb eax, ecx", "sbb rax, rcx", 0x18, Arith));
    v.extend(alu4!("and al, cl", "and ax, cx", "and eax, ecx", "and rax, rcx", 0x20, Logic));
    v.extend(alu4!("sub al, cl", "sub ax, cx", "sub eax, ecx", "sub rax, rcx", 0x28, Arith));
    v.extend(alu4!("xor al, cl", "xor ax, cx", "xor eax, ecx", "xor rax, rcx", 0x30, Logic));
    v.extend(alu4!("cmp al, cl", "cmp ax, cx", "cmp eax, ecx", "cmp rax, rcx", 0x38, Arith));
    v.extend(alu4!("test al, cl", "test ax, cx", "test eax, ecx", "test rax, rcx", 0x84, Logic));
    v.extend(grp4!("inc al", "inc ax", "inc eax", "inc rax", 0xfe, 0xc0, Arith));
    v.extend(grp4!("dec al", "dec ax", "dec eax", "dec rax", 0xfe, 0xc8, Arith));
    v.extend(grp4!("not al", "not ax", "not eax", "not rax", 0xf6, 0xd0, Exact));
    v.extend(grp4!("neg al", "neg ax", "neg eax", "neg rax", 0xf6, 0xd8, Arith));
    v.extend(grp4!("rol al, cl", "rol ax, cl", "rol eax, cl", "rol rax, cl", 0xd2, 0xc0, Rotate));
    v.extend(grp4!("ror al, cl", "ror ax, cl", "ror eax, cl", "ror rax, cl", 0xd2, 0xc8, Rotate));
    v.extend(grp4!("rcl al, cl", "rcl ax, cl", "rcl eax, cl", "rcl rax, cl", 0xd2, 0xd0, Rotate));
    v.extend(grp4!("rcr al, cl", "rcr ax, cl", "rcr eax, cl", "rcr rax, cl", 0xd2, 0xd8, Rotate));
    v.extend(grp4!("shl al, cl", "shl ax, cl", "shl eax, cl", "shl rax, cl", 0xd2, 0xe0, Shift));
    v.extend(grp4!("shr al, cl", "shr ax, cl", "shr eax, cl", "shr rax, cl", 0xd2, 0xe8, Shift));
    v.extend(grp4!("sar al, cl", "sar ax, cl", "sar eax, cl", "sar rax, cl", 0xd2, 0xf8, Shift));
    v.extend(grp4!("mul cl", "mul cx", "mul ecx", "mul rcx", 0xf6, 0xe1, Mul));
    v.extend(grp4!("imul cl", "imul cx", "imul ecx", "imul rcx", 0xf6, 0xe9, Mul));
    v.extend(grp4!("div cl", "div cx", "div ecx", "div rcx", 0xf6, 0xf1, Div));
    v.extend(grp4!("idiv cl", "idiv cx", "idiv ecx", "idiv rcx", 0xf6, 0xf9, Div));
    v.extend(of3!("imul ax, cx", "imul eax, ecx", "imul rax, rcx", [0x0f, 0xaf, 0xc1], Mul));
    v.extend(of3!("bsf ax, cx", "bsf eax, ecx", "bsf rax, rcx", [0x0f, 0xbc, 0xc1], BitScan));
    v.extend(of3!("bsr ax, cx", "bsr eax, ecx", "bsr rax, rcx", [0x0f, 0xbd, 0xc1], BitScan));
    v.extend([
        case!("popcnt ax, cx", 2, Arith, [0x66, 0xf3, 0x0f, 0xb8, 0xc1]),
        case!("popcnt eax, ecx", 4, Arith, [0xf3, 0x0f, 0xb8, 0xc1]),
        case!("popcnt rax, rcx", 8, Arith, [0xf3, 0x48, 0x0f, 0xb8, 0xc1]),
    ]);
    v.extend(of3!("bt ax, cx", "bt eax, ecx", "bt rax, rcx", [0x0f, 0xa3, 0xc8], BitTest));
    v.extend(of3!("bts ax, cx", "bts eax, ecx", "bts rax, rcx", [0x0f, 0xab, 0xc8], BitTest));
    v.extend(of3!("btr ax, cx", "btr eax, ecx", "btr rax, rcx", [0x0f, 0xb3, 0xc8], BitTest));
    v.extend(of3!("btc ax, cx", "btc eax, ecx", "btc rax, rcx", [0x0f, 0xbb, 0xc8], BitTest));
    v.extend(of3!(
        "shld ax, dx, cl",
        "shld eax, edx, cl",
        "shld rax, rdx, cl",
        [0x0f, 0xa5, 0xd0],
        DoubleShift
    ));
    v.extend(of3!(
        "shrd ax, dx, cl",
        "shrd eax, edx, cl",
        "shrd rax, rdx, cl",
        [0x0f, 0xad, 0xd0],
        DoubleShift
    ));
    v.extend([
        case!("xadd al, cl", 1, Arith, [0x0f, 0xc0, 0xc8]),
        case!("xadd eax, ecx", 4, Arith, [0x0f, 0xc1, 0xc8]),
        case!("xadd rax, rcx", 8, Arith, [0x48, 0x0f, 0xc1, 0xc8]),
        case!("cmpxchg dl, cl", 1, Arith, [0x0f, 0xb0, 0xca]),
        case!("cmpxchg dx, cx", 2, Arith, [0x66, 0x0f, 0xb1, 0xca]),
        case!("cmpxchg rdx, rcx", 8, Arith, [0x48, 0x0f, 0xb1, 0xca]),
        case!("sahf", 8, Exact, [0x9e]),
        case!("lahf", 8, Exact, [0x9f]),
        case!("cmc", 8, Exact, [0xf5]),
        case!("cbw", 8, Exact, [0x66, 0x98]),
        case!("cwde", 8, Exact, [0x98]),
        case!("cdqe", 8, Exact, [0x48, 0x98]),
        case!("cwd", 8, Exact, [0x66, 0x99]),
        case!("cdq", 8, Exact, [0x99]),
        case!("cqo", 8, Exact, [0x48, 0x99]),
        case!("bswap eax", 8, Exact, [0x0f, 0xc8]),
        case!("bswap rax", 8, Exact, [0x48, 0x0f, 0xc8]),
        case!("movsx eax, cl", 8, Exact, [0x0f, 0xbe, 0xc1]),
        case!("movsx rax, cx", 8, Exact, [0x48, 0x0f, 0xbf, 0xc1]),
        case!("movzx eax, ch", 8, Exact, [0x0f, 0xb6, 0xc5]),
        case!("movsxd rax, ecx", 8, Exact, [0x48, 0x63, 0xc1]),
        case!("seto al", 8, Exact, [0x0f, 0x90, 0xc0]),
        case!("setno al", 8, Exact, [0x0f, 0x91, 0xc0]),
        case!("setb al", 8, Exact, [0x0f, 0x92, 0xc0]),
        case!("setae al", 8, Exact, [0x0f, 0x93, 0xc0]),
        case!("sete al", 8, Exact, [0x0f, 0x94, 0xc0]),
        case!("setne al", 8, Exact, [0x0f, 0x95, 0xc0]),
        case!("setbe al", 8, Exact, [0x0f, 0x96, 0xc0]),
        case!("seta al", 8, Exact, [0x0f, 0x97, 0xc0]),
        case!("sets al", 8, Exact, [0x0f, 0x98, 0xc0]),
        case!("setns al", 8, Exact, [0x0f, 0x99, 0xc0]),
        case!("setp al", 8, Exact, [0x0f, 0x9a, 0xc0]),
        case!("setnp al", 8, Exact, [0x0f, 0x9b, 0xc0]),
        case!("setl al", 8, Exact, [0x0f, 0x9c, 0xc0]),
        case!("setge al", 8, Exact, [0x0f, 0x9d, 0xc0]),
        case!("setle al", 8, Exact, [0x0f, 0x9e, 0xc0]),
        case!("setg al", 8, Exact, [0x0f, 0x9f, 0xc0]),
        case!("cmovl eax, ecx", 8, Exact, [0x0f, 0x4c, 0xc1]),
        case!("cmovbe rax, rcx", 8, Exact, [0x48, 0x0f, 0x46, 0xc1]),
        case!("cmovp ax, cx", 8, Exact, [0x66, 0x0f, 0x4a, 0xc1]),
    ]);
    v
}

/// The flags a case defines, given its operands.
fn defined(case: &Case, r: &[u64; 3]) -> u64 {
    let bits = u64::from(case.size) * 8;
    let count = r[1] & if case.size == 8 { 0x3f } else { 0x1f };
    match case.kind {
        Kind::Arith | Kind::Exact => STATUS,
        Kind::Logic => STATUS & !AF,
        Kind::Shift => {
            let mut d = STATUS & !AF;
            if count != 1 {
                d &= !OF;
            }
            if count >= bits && !case.text.starts_with("sar") {
                d &= !CF;
            }
            d
        }
        Kind::Rotate => {
            if count == 1 {
                CF | OF
            } else {
                CF
            }
        }
        Kind::Mul => CF | OF,
        Kind::Div => 0,
        Kind::BitScan => ZF,
        Kind::BitTest => CF | ZF,
        Kind::DoubleShift => {
            let mut d = STATUS & !AF;
            if count != 1 {
                d &= !OF;
            }
            d
        }
    }
}

/// Makes the operands valid for the case (no native #DE).
fn prepare(case: &Case, r: &mut [u64; 3]) -> bool {
    let bits = u32::from(case.size) * 8;
    let m = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    match case.kind {
        Kind::Div => {
            let d = r[1] & m;
            if d == 0 {
                return false;
            }
            let signed = case.text.starts_with("idiv");
            if case.size == 1 {
                // AX / CL.
                let ax = r[0] & 0xffff;
                if signed {
                    let q = i64::from(ax as u16 as i16) / i64::from(d as u8 as i8);
                    if !(-128..=127).contains(&q) {
                        return false;
                    }
                } else if ax / d > 0xff {
                    return false;
                }
                return true;
            }
            if signed {
                // rDX the sign of rAX: the quotient fits unless MIN / -1.
                let neg = r[0] & (1 << (bits - 1)) != 0;
                r[2] = if neg { u64::MAX } else { 0 };
                let minus_one = d == m;
                let min = r[0] & m == 1 << (bits - 1);
                !(minus_one && min)
            } else {
                r[2] = (r[2] & m) % d;
                true
            }
        }
        // A 16-bit double shift beyond the width is undefined.
        Kind::DoubleShift if case.size == 2 => (r[1] & 0x1f) <= 16,
        _ => true,
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    /// Random values and the edges (0, 1, all ones, the signs' bits).
    fn operand(&mut self) -> u64 {
        let edges = [
            0,
            1,
            u64::MAX,
            0x7f,
            0x80,
            0xff,
            0x7fff,
            0x8000,
            0xffff,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            i64::MAX as u64,
            1 << 63,
        ];
        match self.next() % 4 {
            0 => edges[(self.next() % edges.len() as u64) as usize],
            1 => self.next() % 70,
            _ => self.next(),
        }
    }
}

#[test]
fn integer_instructions_match_the_processor() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut failures = Vec::new();
    let cases = cases();
    for case in &cases {
        for _ in 0..3000 {
            let mut r = [rng.operand(), rng.operand(), rng.operand()];
            if !prepare(case, &mut r) {
                continue;
            }
            let flags_in = (rng.next() & STATUS) | 0x202;
            // The processor.
            let mut native = r;
            let mut native_flags = flags_in;
            (case.native)(&mut native, &mut native_flags);
            // The interpreter.
            let mut mem = vec![0u8; 0x2000];
            mem[CODE as usize..CODE as usize + case.bytes.len()].copy_from_slice(case.bytes);
            let mut bus = Flat(mem);
            let mut cpu = Cpu { rip: CODE, ..Cpu::default() };
            cpu.gpr[0] = r[0];
            cpu.gpr[1] = r[1];
            cpu.gpr[2] = r[2];
            cpu.set_rflags(flags_in);
            let exit = x64emu::run(&mut cpu, &mut bus, 1);
            let ours = [cpu.gpr[0], cpu.gpr[1], cpu.gpr[2]];
            let d = defined(case, &r);
            let mut regs_ok = ours == native;
            // BSF/BSR of 0: the destination is kept (undefined on Intel).
            if case.kind == Kind::BitScan && r[1] & ((1u128 << (case.size * 8)) - 1) as u64 == 0 {
                regs_ok = ours[1..] == native[1..];
            }
            let flags_ok = (cpu.rflags() ^ native_flags) & d == 0;
            if exit != Exit::Budget
                || cpu.rip != CODE + case.bytes.len() as u64
                || !regs_ok
                || !flags_ok
            {
                failures.push(format!(
                    "{}: in rax={:#x} rcx={:#x} rdx={:#x} flags={:#x}: native {:x?} flags {:#x}, \
                     interpreted {:x?} flags {:#x} ({exit:?}), compared flags {d:#x}",
                    case.text,
                    r[0],
                    r[1],
                    r[2],
                    flags_in,
                    native,
                    native_flags & STATUS,
                    ours,
                    cpu.rflags() & STATUS
                ));
            }
        }
    }
    let shown: Vec<_> = failures.iter().take(40).collect();
    assert!(
        failures.is_empty(),
        "{} mismatches of {} cases:\n{shown:#?}",
        failures.len(),
        cases.len()
    );
}

#[test]
fn division_faults_are_divide_errors() {
    // div rcx with rcx = 0, and idiv of INT64_MIN by -1: #DE, rip at the
    // instruction, registers unchanged.
    for (bytes, rax, rcx, rdx) in [
        (&[0x48u8, 0xf7, 0xf1][..], 5u64, 0u64, 0u64),
        (&[0x48, 0xf7, 0xf9][..], 1 << 63, u64::MAX, u64::MAX),
        (&[0xf6, 0xf1][..], 0x1000, 2, 0),
    ] {
        let mut mem = vec![0u8; 0x2000];
        mem[CODE as usize..CODE as usize + bytes.len()].copy_from_slice(bytes);
        let mut bus = Flat(mem);
        let mut cpu = Cpu { rip: CODE, ..Cpu::default() };
        cpu.gpr[0] = rax;
        cpu.gpr[1] = rcx;
        cpu.gpr[2] = rdx;
        let exit = x64emu::run(&mut cpu, &mut bus, 1);
        assert_eq!(exit, Exit::Exception { vector: 0, error: 0, cr2: None }, "{bytes:x?}");
        assert_eq!((cpu.rip, cpu.gpr[0], cpu.gpr[2]), (CODE, rax, rdx));
    }
}

// ---- SSE floating point -----------------------------------------------------

/// The lanes an SSE case's operands are made of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Lanes {
    Single,
    Double,
    Int32,
}

/// An SSE case: `xmm0 op= xmm1` (or with rax), under a random MXCSR (every
/// exception masked; rounding, DAZ, FZ and the flags random).
struct FpCase {
    text: &'static str,
    bytes: &'static [u8],
    lanes: Lanes,
    native: fn(&mut [u128; 2], &mut u64, &mut u32, &mut u64),
}

macro_rules! fp {
    ($text:literal, $lanes:expr, [$($b:expr),*]) => {
        FpCase {
            text: $text,
            bytes: &[$($b),*],
            lanes: $lanes,
            native: {
                fn f(x: &mut [u128; 2], rax: &mut u64, mxcsr: &mut u32, flags: &mut u64) {
                    let default = 0x1f80u32;
                    // SAFETY: the instruction reads and writes xmm0, xmm1,
                    // rax, MXCSR and RFLAGS only (all declared); MXCSR is
                    // put back to its default (every exception masked, so
                    // none traps) before the block ends; the flags pushed
                    // around it are the status flags.
                    unsafe {
                        core::arch::asm!(
                            "ldmxcsr [{m}]",
                            "movdqu xmm0, [{x}]",
                            "movdqu xmm1, [{x} + 16]",
                            "push {f}", "popfq", $text, "pushfq", "pop {f}",
                            "movdqu [{x}], xmm0",
                            "movdqu [{x} + 16], xmm1",
                            "stmxcsr [{m}]",
                            "ldmxcsr [{d}]",
                            m = in(reg) mxcsr as *mut u32,
                            x = in(reg) x.as_mut_ptr(),
                            d = in(reg) &default,
                            f = inout(reg) *flags,
                            inout("rax") *rax,
                            out("xmm0") _, out("xmm1") _,
                        )
                    }
                }
                f
            },
        }
    };
}

/// The four forms (PS, PD, SS, SD) of a 0F arithmetic opcode.
macro_rules! fp4 {
    ($ps:literal, $pd:literal, $ss:literal, $sd:literal, $op:expr) => {
        [
            fp!($ps, Lanes::Single, [0x0f, $op, 0xc1]),
            fp!($pd, Lanes::Double, [0x66, 0x0f, $op, 0xc1]),
            fp!($ss, Lanes::Single, [0xf3, 0x0f, $op, 0xc1]),
            fp!($sd, Lanes::Double, [0xf2, 0x0f, $op, 0xc1]),
        ]
    };
}

fn fp_cases() -> Vec<FpCase> {
    use Lanes::*;
    let mut v = Vec::new();
    v.extend(fp4!(
        "addps xmm0, xmm1",
        "addpd xmm0, xmm1",
        "addss xmm0, xmm1",
        "addsd xmm0, xmm1",
        0x58
    ));
    v.extend(fp4!(
        "subps xmm0, xmm1",
        "subpd xmm0, xmm1",
        "subss xmm0, xmm1",
        "subsd xmm0, xmm1",
        0x5c
    ));
    v.extend(fp4!(
        "mulps xmm0, xmm1",
        "mulpd xmm0, xmm1",
        "mulss xmm0, xmm1",
        "mulsd xmm0, xmm1",
        0x59
    ));
    v.extend(fp4!(
        "divps xmm0, xmm1",
        "divpd xmm0, xmm1",
        "divss xmm0, xmm1",
        "divsd xmm0, xmm1",
        0x5e
    ));
    v.extend(fp4!(
        "minps xmm0, xmm1",
        "minpd xmm0, xmm1",
        "minss xmm0, xmm1",
        "minsd xmm0, xmm1",
        0x5d
    ));
    v.extend(fp4!(
        "maxps xmm0, xmm1",
        "maxpd xmm0, xmm1",
        "maxss xmm0, xmm1",
        "maxsd xmm0, xmm1",
        0x5f
    ));
    v.extend(fp4!(
        "sqrtps xmm0, xmm1",
        "sqrtpd xmm0, xmm1",
        "sqrtss xmm0, xmm1",
        "sqrtsd xmm0, xmm1",
        0x51
    ));
    v.extend([
        fp!("cmpss xmm0, xmm1, 0", Single, [0xf3, 0x0f, 0xc2, 0xc1, 0]),
        fp!("cmpss xmm0, xmm1, 1", Single, [0xf3, 0x0f, 0xc2, 0xc1, 1]),
        fp!("cmpss xmm0, xmm1, 2", Single, [0xf3, 0x0f, 0xc2, 0xc1, 2]),
        fp!("cmpss xmm0, xmm1, 3", Single, [0xf3, 0x0f, 0xc2, 0xc1, 3]),
        fp!("cmpss xmm0, xmm1, 4", Single, [0xf3, 0x0f, 0xc2, 0xc1, 4]),
        fp!("cmpss xmm0, xmm1, 5", Single, [0xf3, 0x0f, 0xc2, 0xc1, 5]),
        fp!("cmpss xmm0, xmm1, 6", Single, [0xf3, 0x0f, 0xc2, 0xc1, 6]),
        fp!("cmpss xmm0, xmm1, 7", Single, [0xf3, 0x0f, 0xc2, 0xc1, 7]),
        fp!("cmpsd xmm0, xmm1, 1", Double, [0xf2, 0x0f, 0xc2, 0xc1, 1]),
        fp!("cmpsd xmm0, xmm1, 4", Double, [0xf2, 0x0f, 0xc2, 0xc1, 4]),
        fp!("cmpps xmm0, xmm1, 6", Single, [0x0f, 0xc2, 0xc1, 6]),
        fp!("cmppd xmm0, xmm1, 3", Double, [0x66, 0x0f, 0xc2, 0xc1, 3]),
        fp!("ucomiss xmm0, xmm1", Single, [0x0f, 0x2e, 0xc1]),
        fp!("comiss xmm0, xmm1", Single, [0x0f, 0x2f, 0xc1]),
        fp!("ucomisd xmm0, xmm1", Double, [0x66, 0x0f, 0x2e, 0xc1]),
        fp!("comisd xmm0, xmm1", Double, [0x66, 0x0f, 0x2f, 0xc1]),
        fp!("cvtsi2ss xmm0, eax", Single, [0xf3, 0x0f, 0x2a, 0xc0]),
        fp!("cvtsi2ss xmm0, rax", Single, [0xf3, 0x48, 0x0f, 0x2a, 0xc0]),
        fp!("cvtsi2sd xmm0, eax", Double, [0xf2, 0x0f, 0x2a, 0xc0]),
        fp!("cvtsi2sd xmm0, rax", Double, [0xf2, 0x48, 0x0f, 0x2a, 0xc0]),
        fp!("cvttss2si eax, xmm1", Single, [0xf3, 0x0f, 0x2c, 0xc1]),
        fp!("cvttss2si rax, xmm1", Single, [0xf3, 0x48, 0x0f, 0x2c, 0xc1]),
        fp!("cvtss2si eax, xmm1", Single, [0xf3, 0x0f, 0x2d, 0xc1]),
        fp!("cvtss2si rax, xmm1", Single, [0xf3, 0x48, 0x0f, 0x2d, 0xc1]),
        fp!("cvttsd2si eax, xmm1", Double, [0xf2, 0x0f, 0x2c, 0xc1]),
        fp!("cvttsd2si rax, xmm1", Double, [0xf2, 0x48, 0x0f, 0x2c, 0xc1]),
        fp!("cvtsd2si eax, xmm1", Double, [0xf2, 0x0f, 0x2d, 0xc1]),
        fp!("cvtsd2si rax, xmm1", Double, [0xf2, 0x48, 0x0f, 0x2d, 0xc1]),
        fp!("cvtss2sd xmm0, xmm1", Single, [0xf3, 0x0f, 0x5a, 0xc1]),
        fp!("cvtsd2ss xmm0, xmm1", Double, [0xf2, 0x0f, 0x5a, 0xc1]),
        fp!("cvtps2pd xmm0, xmm1", Single, [0x0f, 0x5a, 0xc1]),
        fp!("cvtpd2ps xmm0, xmm1", Double, [0x66, 0x0f, 0x5a, 0xc1]),
        fp!("cvtdq2ps xmm0, xmm1", Int32, [0x0f, 0x5b, 0xc1]),
        fp!("cvtps2dq xmm0, xmm1", Single, [0x66, 0x0f, 0x5b, 0xc1]),
        fp!("cvttps2dq xmm0, xmm1", Single, [0xf3, 0x0f, 0x5b, 0xc1]),
        fp!("cvttpd2dq xmm0, xmm1", Double, [0x66, 0x0f, 0xe6, 0xc1]),
        fp!("cvtpd2dq xmm0, xmm1", Double, [0xf2, 0x0f, 0xe6, 0xc1]),
        fp!("cvtdq2pd xmm0, xmm1", Int32, [0xf3, 0x0f, 0xe6, 0xc1]),
        // SSE3.
        fp!("movsldup xmm0, xmm1", Single, [0xf3, 0x0f, 0x12, 0xc1]),
        fp!("movshdup xmm0, xmm1", Single, [0xf3, 0x0f, 0x16, 0xc1]),
        fp!("movddup xmm0, xmm1", Double, [0xf2, 0x0f, 0x12, 0xc1]),
        fp!("haddps xmm0, xmm1", Single, [0xf2, 0x0f, 0x7c, 0xc1]),
        fp!("haddpd xmm0, xmm1", Double, [0x66, 0x0f, 0x7c, 0xc1]),
        fp!("hsubps xmm0, xmm1", Single, [0xf2, 0x0f, 0x7d, 0xc1]),
        fp!("hsubpd xmm0, xmm1", Double, [0x66, 0x0f, 0x7d, 0xc1]),
        fp!("addsubps xmm0, xmm1", Single, [0xf2, 0x0f, 0xd0, 0xc1]),
        fp!("addsubpd xmm0, xmm1", Double, [0x66, 0x0f, 0xd0, 0xc1]),
    ]);
    v
}

impl Rng {
    /// A binary32 or binary64 operand: the special values (zeros,
    /// denormals, the extremes, infinities, NaNs of both kinds), values
    /// near an integer type's limits, ordinary and random bit patterns;
    /// sometimes `near` (the other operand) nudged or negated, for
    /// cancellation and ties.
    fn float(&mut self, double: bool, near: u64) -> u64 {
        let (sign, emax, m) =
            if double { (1u64 << 63, 0x7ffu64, 52) } else { (1u64 << 31, 0xff, 23) };
        let bias = emax >> 1;
        let s = if self.next() & 1 == 0 { 0 } else { sign };
        let frac = self.next() & ((1 << m) - 1);
        let r = self.next() % 16;
        match r {
            0 => s,
            1 => s | (frac | 1),                            // denormal
            2 => s | (1 << m),                              // smallest normal
            3 => s | (emax << m),                           // infinity
            4 => s | (emax << m) | (frac | (1 << (m - 1))), // QNaN
            5 => s | (emax << m) | ((frac >> 1) | 1),       // SNaN
            6 => s | (((emax - 1) << m) | frac),            // huge
            // Near 2^31 and 2^63 (the integer conversions' limits).
            7 => s | ((bias + if self.next() & 1 == 0 { 31 } else { 63 }) << m) | (frac & 0xff),
            8 => s | ((bias + 30) << m) | ((1 << m) - 1 - (frac & 3)),
            9 => near ^ (self.next() & 3),
            10 => near ^ sign,
            11 => s | ((bias + (self.next() % 40)) << m) | (frac & !0xfff),
            12 => s | ((self.next() % 3) << m) | frac, // tiny
            _ => s | (((bias - 20 + self.next() % 40) << m) | frac),
        }
    }
}

#[test]
fn sse_floating_point_matches_the_processor() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut failures = Vec::new();
    let cases = fp_cases();
    for case in &cases {
        for _ in 0..4000 {
            let mut x = [0u128; 2];
            let (bits, n) = match case.lanes {
                Lanes::Single => (32, 4),
                Lanes::Double => (64, 2),
                Lanes::Int32 => (32, 4),
            };
            for k in 0..n {
                let a = match case.lanes {
                    Lanes::Int32 => rng.operand() & 0xffff_ffff,
                    l => rng.float(l == Lanes::Double, 0),
                };
                let b = match case.lanes {
                    Lanes::Int32 => rng.operand() & 0xffff_ffff,
                    l => rng.float(l == Lanes::Double, a),
                };
                x[0] |= u128::from(a) << (bits * k);
                x[1] |= u128::from(b) << (bits * k);
            }
            let rax = rng.operand();
            let mxcsr = 0x1f80
                | ((rng.next() as u32 & 3) << 13)
                | (if rng.next().is_multiple_of(4) { 1 << 6 } else { 0 })
                | (if rng.next().is_multiple_of(4) { 1 << 15 } else { 0 })
                | (rng.next() as u32 & 0x3f);
            let flags_in = (rng.next() & STATUS) | 0x202;
            let (mut nx, mut nrax, mut nmx, mut nfl) = (x, rax, mxcsr, flags_in);
            (case.native)(&mut nx, &mut nrax, &mut nmx, &mut nfl);

            let mut mem = vec![0u8; 0x2000];
            mem[CODE as usize..CODE as usize + case.bytes.len()].copy_from_slice(case.bytes);
            let mut bus = Flat(mem);
            let mut cpu = Cpu { rip: CODE, ..Cpu::default() };
            cpu.xmm[0] = x[0];
            cpu.xmm[1] = x[1];
            cpu.gpr[0] = rax;
            cpu.mxcsr = mxcsr;
            cpu.set_rflags(flags_in);
            let exit = x64emu::run(&mut cpu, &mut bus, 1);
            if exit != Exit::Budget
                || cpu.xmm[0] != nx[0]
                || cpu.gpr[0] != nrax
                || cpu.mxcsr != nmx
                || cpu.rflags() & STATUS != nfl & STATUS
            {
                failures.push(format!(
                    "{}: in xmm0={:#034x} xmm1={:#034x} rax={rax:#x} mxcsr={mxcsr:#x}: native \
                     xmm0={:#034x} rax={nrax:#x} mxcsr={nmx:#x} flags={:#x}; interpreted \
                     xmm0={:#034x} rax={:#x} mxcsr={:#x} flags={:#x} ({exit:?})",
                    case.text,
                    x[0],
                    x[1],
                    nx[0],
                    nfl & STATUS,
                    cpu.xmm[0],
                    cpu.gpr[0],
                    cpu.mxcsr,
                    cpu.rflags() & STATUS,
                ));
            }
        }
    }
    let shown: Vec<_> = failures.iter().take(40).collect();
    assert!(
        failures.is_empty(),
        "{} mismatches of {} cases:\n{shown:#?}",
        failures.len(),
        cases.len()
    );
}

// ---- x87 ----------------------------------------------------------------------

/// An FXSAVE image (the x87 state an x87 case starts from and ends with).
#[derive(Clone, Copy)]
#[repr(C, align(16))]
struct Fx([u8; 512]);

/// What a case's memory operand holds before it runs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum XMem {
    /// Random bytes (a store's destination, or no memory operand).
    Junk,
    F32,
    F64,
    F80,
    I16,
    I32,
    I64,
    Bcd,
    /// A control word.
    Cw,
    /// An FSTENV/FSAVE image (28 or 14 bytes, then 80 of registers).
    Env28,
    Env14,
}

/// How a case's results are compared.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum XKind {
    /// Bit for bit (but FOP, FIP and FDP, which say where the last
    /// instruction was and differ by construction).
    Exact,
    /// An environment stored at [rcx] (`n` bytes): its instruction and
    /// operand pointers and opcode not compared.
    Env(usize),
    /// A transcendental instruction: results within the documented error
    /// (one unit in the last place), C1 only where the results agree.
    Trans,
}

struct XCase {
    text: &'static str,
    mem: XMem,
    kind: XKind,
    native: fn(&mut Fx, &mut [u8; 128], &mut u64, &mut u64) -> (usize, usize),
}

macro_rules! x87 {
    ($text:literal, $mem:ident, $kind:expr) => {
        XCase {
            text: $text,
            mem: XMem::$mem,
            kind: $kind,
            native: {
                fn f(
                    img: &mut Fx,
                    mem: &mut [u8; 128],
                    rax: &mut u64,
                    flags: &mut u64,
                ) -> (usize, usize) {
                    let mut save = Fx([0; 512]);
                    let (s, e): (usize, usize);
                    // SAFETY: the block saves the whole x87/SSE state,
                    // loads the case's (no exception pending, so the
                    // instruction cannot raise #MF; FXSAVE and FXRSTOR do
                    // not wait), runs the one instruction on it, rax, the
                    // status flags and the 128 bytes at rcx, saves the
                    // result and restores the state it found. The labels
                    // give the instruction's bytes, which are only read.
                    unsafe {
                        core::arch::asm!(
                            "lea {s}, [rip + 2f]",
                            "lea {e}, [rip + 3f]",
                            "fxsave64 [{save}]",
                            "fxrstor64 [{img}]",
                            "push {f}", "popfq",
                            "2:",
                            $text,
                            "3:",
                            "pushfq", "pop {f}",
                            "fxsave64 [{img}]",
                            "fxrstor64 [{save}]",
                            save = in(reg) save.0.as_mut_ptr(),
                            img = in(reg) img.0.as_mut_ptr(),
                            f = inout(reg) *flags,
                            s = out(reg) s,
                            e = out(reg) e,
                            inout("rax") *rax,
                            in("rcx") mem.as_mut_ptr(),
                        )
                    }
                    (s, e)
                }
                f
            },
        }
    };
}

fn x87_cases() -> Vec<XCase> {
    use XKind::*;
    let t = Trans;
    vec![
        // Loads.
        x87!("fld dword ptr [rcx]", F32, Exact),
        x87!("fld qword ptr [rcx]", F64, Exact),
        x87!("fld tbyte ptr [rcx]", F80, Exact),
        x87!("fld st(0)", Junk, Exact),
        x87!("fld st(3)", Junk, Exact),
        x87!("fild word ptr [rcx]", I16, Exact),
        x87!("fild dword ptr [rcx]", I32, Exact),
        x87!("fild qword ptr [rcx]", I64, Exact),
        x87!("fbld tbyte ptr [rcx]", Bcd, Exact),
        x87!("fld1", Junk, Exact),
        x87!("fldl2t", Junk, Exact),
        x87!("fldl2e", Junk, Exact),
        x87!("fldpi", Junk, Exact),
        x87!("fldlg2", Junk, Exact),
        x87!("fldln2", Junk, Exact),
        x87!("fldz", Junk, Exact),
        // Stores.
        x87!("fst dword ptr [rcx]", Junk, Exact),
        x87!("fstp dword ptr [rcx]", Junk, Exact),
        x87!("fst qword ptr [rcx]", Junk, Exact),
        x87!("fstp qword ptr [rcx]", Junk, Exact),
        x87!("fstp tbyte ptr [rcx]", Junk, Exact),
        x87!("fst st(3)", Junk, Exact),
        x87!("fstp st(3)", Junk, Exact),
        x87!("fstp st(0)", Junk, Exact),
        x87!("fist word ptr [rcx]", Junk, Exact),
        x87!("fistp word ptr [rcx]", Junk, Exact),
        x87!("fist dword ptr [rcx]", Junk, Exact),
        x87!("fistp dword ptr [rcx]", Junk, Exact),
        x87!("fistp qword ptr [rcx]", Junk, Exact),
        x87!("fisttp word ptr [rcx]", Junk, Exact),
        x87!("fisttp dword ptr [rcx]", Junk, Exact),
        x87!("fisttp qword ptr [rcx]", Junk, Exact),
        x87!("fbstp tbyte ptr [rcx]", Junk, Exact),
        // Arithmetic: registers.
        x87!("fadd st, st(1)", Junk, Exact),
        x87!("fadd st(2), st", Junk, Exact),
        x87!("faddp st(1), st", Junk, Exact),
        x87!("fmul st, st(1)", Junk, Exact),
        x87!("fmul st(2), st", Junk, Exact),
        x87!("fmulp st(1), st", Junk, Exact),
        x87!("fsub st, st(1)", Junk, Exact),
        x87!("fsubr st, st(1)", Junk, Exact),
        x87!(".byte 0xdc, 0xe2", Junk, Exact),
        x87!(".byte 0xdc, 0xea", Junk, Exact),
        x87!(".byte 0xde, 0xe1", Junk, Exact),
        x87!(".byte 0xde, 0xe9", Junk, Exact),
        x87!("fdiv st, st(1)", Junk, Exact),
        x87!("fdivr st, st(1)", Junk, Exact),
        x87!(".byte 0xdc, 0xf2", Junk, Exact),
        x87!(".byte 0xdc, 0xfa", Junk, Exact),
        x87!(".byte 0xde, 0xf1", Junk, Exact),
        x87!(".byte 0xde, 0xf9", Junk, Exact),
        // Arithmetic: memory.
        x87!("fadd dword ptr [rcx]", F32, Exact),
        x87!("fadd qword ptr [rcx]", F64, Exact),
        x87!("fmul dword ptr [rcx]", F32, Exact),
        x87!("fmul qword ptr [rcx]", F64, Exact),
        x87!("fsub dword ptr [rcx]", F32, Exact),
        x87!("fsubr qword ptr [rcx]", F64, Exact),
        x87!("fdiv qword ptr [rcx]", F64, Exact),
        x87!("fdivr dword ptr [rcx]", F32, Exact),
        x87!("fiadd dword ptr [rcx]", I32, Exact),
        x87!("fimul word ptr [rcx]", I16, Exact),
        x87!("fisub dword ptr [rcx]", I32, Exact),
        x87!("fisubr word ptr [rcx]", I16, Exact),
        x87!("fidiv dword ptr [rcx]", I32, Exact),
        x87!("fidivr word ptr [rcx]", I16, Exact),
        // Others on ST(0).
        x87!("fsqrt", Junk, Exact),
        x87!("fabs", Junk, Exact),
        x87!("fchs", Junk, Exact),
        x87!("frndint", Junk, Exact),
        x87!("fscale", Junk, Exact),
        x87!("fxtract", Junk, Exact),
        x87!("fprem", Junk, Exact),
        x87!("fprem1", Junk, Exact),
        // Comparisons.
        x87!("fcom st(1)", Junk, Exact),
        x87!("fcomp st(2)", Junk, Exact),
        x87!("fcompp", Junk, Exact),
        x87!("fucom st(1)", Junk, Exact),
        x87!("fucomp st(2)", Junk, Exact),
        x87!("fucompp", Junk, Exact),
        x87!("fcom dword ptr [rcx]", F32, Exact),
        x87!("fcomp qword ptr [rcx]", F64, Exact),
        x87!("ficom word ptr [rcx]", I16, Exact),
        x87!("ficomp dword ptr [rcx]", I32, Exact),
        x87!("fcomi st, st(1)", Junk, Exact),
        x87!("fucomi st, st(1)", Junk, Exact),
        x87!("fcomip st, st(1)", Junk, Exact),
        x87!("fucomip st, st(1)", Junk, Exact),
        x87!("ftst", Junk, Exact),
        x87!("fxam", Junk, Exact),
        // The stack.
        x87!("fxch st(1)", Junk, Exact),
        x87!("fxch st(5)", Junk, Exact),
        x87!("ffree st(2)", Junk, Exact),
        x87!(".byte 0xdf, 0xc2", Junk, Exact),
        x87!("fincstp", Junk, Exact),
        x87!("fdecstp", Junk, Exact),
        x87!("fnop", Junk, Exact),
        x87!("fcmovb st, st(1)", Junk, Exact),
        x87!("fcmove st, st(2)", Junk, Exact),
        x87!("fcmovbe st, st(1)", Junk, Exact),
        x87!("fcmovu st, st(1)", Junk, Exact),
        x87!("fcmovnb st, st(1)", Junk, Exact),
        x87!("fcmovne st, st(2)", Junk, Exact),
        x87!("fcmovnbe st, st(1)", Junk, Exact),
        x87!("fcmovnu st, st(1)", Junk, Exact),
        // Control and environment.
        x87!("fldcw [rcx]", Cw, Exact),
        x87!("fnstcw [rcx]", Junk, Exact),
        x87!("fnstsw [rcx]", Junk, Exact),
        x87!("fnstsw ax", Junk, Exact),
        x87!("fnclex", Junk, Exact),
        x87!("fninit", Junk, Exact),
        x87!("fnstenv [rcx]", Junk, Env(28)),
        x87!(".byte 0x66, 0xd9, 0x31", Junk, Env(14)),
        x87!("fldenv [rcx]", Env28, Exact),
        x87!(".byte 0x66, 0xd9, 0x21", Env14, Exact),
        x87!("fnsave [rcx]", Junk, Env(108)),
        x87!(".byte 0x66, 0xdd, 0x31", Junk, Env(94)),
        x87!("frstor [rcx]", Env28, Exact),
        x87!(".byte 0x66, 0xdd, 0x21", Env14, Exact),
        x87!("fwait", Junk, Exact),
        // Transcendentals.
        x87!("f2xm1", Junk, t),
        x87!("fyl2x", Junk, t),
        x87!("fyl2xp1", Junk, t),
        x87!("fptan", Junk, t),
        x87!("fpatan", Junk, t),
        x87!("fsin", Junk, t),
        x87!("fcos", Junk, t),
        x87!("fsincos", Junk, t),
    ]
}

/// An 80-bit value: the special encodings (zeros, denormals and
/// pseudo-denormals, infinities, NaNs, the unsupported ones), values at
/// the edges of the formats a store rounds to and of the integers,
/// values that round at a precision's boundary, ordinary ones; sometimes
/// `near` nudged or negated (cancellation, ties, equal compares).
fn x87_value(rng: &mut Rng, near: [u8; 10]) -> [u8; 10] {
    let s: u16 = if rng.next() & 1 == 0 { 0 } else { 0x8000 };
    let r = rng.next();
    let int = 1u64 << 63;
    let (se, sig): (u16, u64) = match rng.next() % 24 {
        0 => (s, 0),
        1 => (s, r >> 1 | 1),
        2 => (s, r | int),
        3 => (s | 1, r | int),
        4 => (s | 0x7fff, int),
        5 => (s | 0x7fff, r | int | 1 << 62),
        6 => (s | 0x7fff, (r & !(1 << 62)) | int | 1),
        7 => (0xffff, 0xc000_0000_0000_0000),
        // Pseudo-infinity, pseudo-NaN, unnormal.
        8 => (s | if r & 1 == 0 { 0x7fff } else { 1 + (r >> 50) as u16 % 0x7ffe }, r >> 1),
        9 => (s | (0x7ffe - (r % 4) as u16), r | int),
        10 => (s | (1 + (r % 70) as u16), r | int),
        11 | 12 => {
            let v = u64::from_le_bytes(near[..8].try_into().unwrap());
            let e = u16::from_le_bytes([near[8], near[9]]);
            match rng.next() % 4 {
                0 => (e, v.wrapping_add(1)),
                1 => (e, v.wrapping_sub(1)),
                2 => (e ^ 0x8000, v),
                _ => (e, v),
            }
        }
        // Integers and halves (FIST, FRNDINT, FBSTP).
        13 => {
            let k = (rng.next() % 66) as u16;
            (s | (0x3fff + k), (r | int) & !(u64::MAX >> (k + 2).min(63)))
        }
        // A tail that ties or nearly ties at 24, 53 or 64 bits.
        14 => {
            let tail = [40, 11, 1][(rng.next() % 3) as usize];
            let pat = match rng.next() % 3 {
                0 => 1u64 << (tail - 1),
                1 => (1u64 << (tail - 1)) - 1,
                _ => (1u64 << (tail - 1)) + 1,
            };
            (
                s | (0x3fff - 20 + (rng.next() % 40) as u16),
                ((r | int) & !((1u64 << tail) - 1)) | pat,
            )
        }
        // At the binary32 and binary64 ranges' ends.
        15 => {
            let edge: [i32; 8] = [127, 128, -126, -149, -150, 1023, -1022, -1074];
            let e = edge[(rng.next() % 8) as usize] + (rng.next() % 3) as i32 - 1;
            (s | (0x3fff + e) as u16, r | int)
        }
        // Exactly a binary32 or binary64 value.
        16 => (s | (0x3fff - 30 + (rng.next() % 60) as u16), (r | int) & !0x7ff),
        17 => (s | (0x3fff - 30 + (rng.next() % 60) as u16), (r | int) & !0xff_ffff_ffff),
        // Small values (FSIN, F2XM1...) and moderate ones.
        18 => (s | (0x3fff - (rng.next() % 70) as u16), r | int),
        _ => (s | (0x3fff - 20 + (rng.next() % 40) as u16), r | int),
    };
    let mut b = [0u8; 10];
    b[..8].copy_from_slice(&sig.to_le_bytes());
    b[8..].copy_from_slice(&se.to_le_bytes());
    b
}

/// A control word: rounding and precision random, the exceptions mostly
/// masked (sometimes some not: their responses differ).
fn x87_fcw(rng: &mut Rng) -> u16 {
    let masks = if rng.next().is_multiple_of(4) { (rng.next() & 0x3f) as u16 } else { 0x3f };
    let pc = [0u16, 2, 3, 3, 1][(rng.next() % 5) as usize];
    let rc = (rng.next() & 3) as u16;
    0x40 | masks | pc << 8 | rc << 10
}

/// A status word with nothing pending: flags only where masked, TOP and
/// the condition codes random.
fn x87_fsw(rng: &mut Rng, fcw: u16) -> u16 {
    let flags = (rng.next() as u16) & fcw & 0x3f;
    let sf = if flags & 1 != 0 && rng.next() & 1 == 0 { 0x40 } else { 0 };
    let cc = (rng.next() as u16) & 0x4700;
    let top = (rng.next() as u16 & 7) << 11;
    flags | sf | cc | top
}

/// A random x87 state as FXSAVE keeps it (MXCSR at its default).
fn x87_state(rng: &mut Rng) -> Fx {
    let mut img = Fx([0; 512]);
    let fcw = x87_fcw(rng);
    let fsw = x87_fsw(rng, fcw);
    let ftw = match rng.next() % 5 {
        0 | 1 => 0xff,
        2 => !(1 << ((fsw >> 11) & 7)),
        _ => rng.next() as u8,
    };
    img.0[0..2].copy_from_slice(&fcw.to_le_bytes());
    img.0[2..4].copy_from_slice(&fsw.to_le_bytes());
    img.0[4] = ftw;
    img.0[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
    let mut prev = [0u8; 10];
    for k in 0..8 {
        prev = x87_value(rng, prev);
        img.0[32 + 16 * k..42 + 16 * k].copy_from_slice(&prev);
    }
    img
}

/// The memory a case starts with.
fn x87_memory(rng: &mut Rng, kind: XMem, img: &Fx) -> [u8; 128] {
    let mut m = [0u8; 128];
    for b in m.iter_mut() {
        *b = rng.next() as u8;
    }
    let st0: [u8; 10] = img.0[32..42].try_into().unwrap();
    match kind {
        XMem::Junk => {}
        XMem::F32 => m[..4].copy_from_slice(&(rng.float(false, 0) as u32).to_le_bytes()),
        XMem::F64 => m[..8].copy_from_slice(&rng.float(true, 0).to_le_bytes()),
        XMem::F80 => m[..10].copy_from_slice(&x87_value(rng, st0)),
        XMem::I16 | XMem::I32 | XMem::I64 => m[..8].copy_from_slice(&rng.operand().to_le_bytes()),
        XMem::Bcd => {
            let digits = rng.next() % 19;
            for k in 0..9 {
                let lo = if 2 * k < digits { rng.next() % 10 } else { 0 };
                let hi = if 2 * k + 1 < digits { rng.next() % 10 } else { 0 };
                m[k as usize] = (lo | hi << 4) as u8;
            }
            m[9] = if rng.next() & 1 == 0 { 0 } else { 0x80 };
        }
        XMem::Cw => m[..2].copy_from_slice(&x87_fcw(rng).to_le_bytes()),
        XMem::Env28 | XMem::Env14 => {
            let fcw = x87_fcw(rng);
            let fsw = x87_fsw(rng, fcw);
            let ftw = match rng.next() % 3 {
                0 => 0u16,
                1 => 0xffff,
                _ => rng.next() as u16,
            };
            let n = if kind == XMem::Env28 { 28 } else { 14 };
            let step = if n == 28 { 4 } else { 2 };
            m[0..2].copy_from_slice(&fcw.to_le_bytes());
            m[step..step + 2].copy_from_slice(&fsw.to_le_bytes());
            m[2 * step..2 * step + 2].copy_from_slice(&ftw.to_le_bytes());
            let mut prev = st0;
            for k in 0..8 {
                prev = x87_value(rng, prev);
                m[n + 10 * k..n + 10 * k + 10].copy_from_slice(&prev);
            }
        }
    }
    m
}

/// A description of an x87 state for a failure's report: control,
/// status, tags and the registers from ST(0).
fn x87_show(img: &[u8; 512]) -> String {
    let w = |k: usize| u16::from_le_bytes([img[k], img[k + 1]]);
    let top = usize::from((img[3] >> 3) & 7);
    let mut s = format!("fcw={:04x} fsw={:04x} ftw={:02x}", w(0), w(2), img[4]);
    for i in 0..8 {
        let p = (top + i) & 7;
        let r = &img[32 + 16 * i..42 + 16 * i];
        let sig = u64::from_le_bytes(r[..8].try_into().unwrap());
        let se = u16::from_le_bytes([r[8], r[9]]);
        let empty = if img[4] & (1 << p) == 0 { "e" } else { "" };
        s += &format!(" st{i}{empty}={se:04x}:{sig:016x}");
    }
    s
}

/// The x87 part of two FXSAVE images, FOP, FIP and FDP aside.
fn x87_same(a: &[u8; 512], b: &[u8; 512]) -> bool {
    a[0..6] == b[0..6] && a[32..160] == b[32..160]
}

/// A transcendental case's comparison: the registers each within one
/// unit in the last place, the status words alike but C1. C1 then tells
/// which way the processor's own approximation was rounded, which a more
/// accurate value need not share; it is compared where it reports a stack
/// fault (SF raised by the instruction).
fn x87_close(input: &[u8; 512], a: &[u8; 512], b: &[u8; 512]) -> bool {
    if a[0..2] != b[0..2] || a[4] != b[4] {
        return false;
    }
    let mut differ = false;
    for k in 0..8 {
        let ra = &a[32 + 16 * k..42 + 16 * k];
        let rb = &b[32 + 16 * k..42 + 16 * k];
        if ra == rb {
            continue;
        }
        differ = true;
        let va = u128::from_le_bytes([ra, &[0u8; 6]].concat().try_into().unwrap());
        let vb = u128::from_le_bytes([rb, &[0u8; 6]].concat().try_into().unwrap());
        // Same sign, adjacent encodings (a carry into the exponent
        // included): the integer bit set on both sides.
        let mag = |v: u128| {
            let se = (v >> 64) as u64 & 0x7fff;
            let sig = v as u64 & !(1 << 63);
            (se << 63) | sig
        };
        if (va ^ vb) >> 79 != 0 || mag(va).abs_diff(mag(vb)) > 1 {
            return false;
        }
    }
    let fa = u16::from_le_bytes([a[2], a[3]]);
    let fb = u16::from_le_bytes([b[2], b[3]]);
    let fin = u16::from_le_bytes([input[2], input[3]]);
    let stack_fault = fa & !fin & 0x40 != 0;
    let mask = if differ || !stack_fault { !0x200u16 } else { !0 };
    fa & mask == fb & mask
}

#[test]
fn x87_matches_the_processor() {
    const MEM: u64 = 0x2000;
    let mut rng = Rng(0x5851_f42d_4c95_7f2d);
    let mut failures = Vec::new();
    let cases = x87_cases();
    let runs: usize = std::env::var("X87_RUNS").ok().and_then(|v| v.parse().ok()).unwrap_or(3000);
    let only = std::env::var("X87_ONLY").ok();
    for case in &cases {
        if only.as_deref().is_some_and(|o| !case.text.contains(o)) {
            continue;
        }
        for _ in 0..runs {
            let img = x87_state(&mut rng);
            let mem = x87_memory(&mut rng, case.mem, &img);
            let rax = rng.next();
            let flags_in = (rng.next() & STATUS) | 0x202;
            // The processor.
            let (mut nimg, mut nmem, mut nrax, mut nflags) = (img, mem, rax, flags_in);
            let (s, e) = (case.native)(&mut nimg, &mut nmem, &mut nrax, &mut nflags);
            // SAFETY: s..e are the bytes of the instruction the block ran
            // (its own code, mapped and readable).
            let bytes = unsafe { core::slice::from_raw_parts(s as *const u8, e - s) };
            // The interpreter.
            let mut flat = vec![0u8; 0x3000];
            flat[CODE as usize..CODE as usize + bytes.len()].copy_from_slice(bytes);
            flat[MEM as usize..MEM as usize + 128].copy_from_slice(&mem);
            let mut bus = Flat(flat);
            let mut cpu = Cpu { rip: CODE, ..Cpu::default() };
            cpu.gpr[0] = rax;
            cpu.gpr[1] = MEM;
            cpu.set_rflags(flags_in);
            cpu.fxrstor(&img.0);
            let exit = x64emu::run(&mut cpu, &mut bus, 1);
            let mut ours = [0u8; 512];
            cpu.fxsave(&mut ours);
            let omem = &bus.0[MEM as usize..MEM as usize + 128];
            let mem_ok = match case.kind {
                XKind::Env(n) => {
                    // The environment's pointers and opcode aside.
                    let (from, to) = if n == 28 || n == 108 { (12, 28) } else { (6, 14) };
                    omem[..from] == nmem[..from] && omem[to..] == nmem[to..]
                }
                _ => omem == nmem,
            };
            let state_ok = match case.kind {
                XKind::Trans => x87_close(&img.0, &nimg.0, &ours),
                _ => x87_same(&nimg.0, &ours),
            };
            if exit != Exit::Budget
                || cpu.rip != CODE + bytes.len() as u64
                || !state_ok
                || !mem_ok
                || cpu.gpr[0] != nrax
                || cpu.rflags() & STATUS != nflags & STATUS
            {
                failures.push(format!(
                    "{}:\n  in      {} mem={:02x?} flags={:#x}\n  native  {} mem={:02x?} rax={:#x} \
                     flags={:#x}\n  interp  {} mem={:02x?} rax={:#x} flags={:#x} ({exit:?})",
                    case.text,
                    x87_show(&img.0),
                    &mem[..16],
                    flags_in & STATUS,
                    x87_show(&nimg.0),
                    &nmem[..16],
                    nrax,
                    nflags & STATUS,
                    x87_show(&ours),
                    &omem[..16],
                    cpu.gpr[0],
                    cpu.rflags() & STATUS,
                ));
            }
        }
    }
    let mut per: std::collections::BTreeMap<&str, usize> = Default::default();
    for f in &failures {
        *per.entry(f.split(':').next().unwrap()).or_default() += 1;
    }
    let shown: Vec<_> = failures.iter().take(30).collect();
    assert!(
        failures.is_empty(),
        "{} mismatches of {} cases; per case {per:?}:\n{}",
        failures.len(),
        cases.len(),
        shown.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n")
    );
}
